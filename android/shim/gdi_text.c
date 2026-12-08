/* GDI's text, as much as xuidll's font renderer uses (FUN_41864bbc and the one Ghidra
 * calls UI__XuiPivot__Virtual07): CreateFontIndirectW picks one of the TrueType files in
 * \Windows (WinCE's installed fonts) by face name, weight and italic; GetTextMetricsW and
 * GetCharABCWidths measure it; ExtTextOutW draws glyphs into the 32-bit bitmap selected
 * into a memory DC, which xuidll copies into its glyph texture (it reads the low byte).
 *
 * The TrueType reading is the format's plain outline (no hinting): glyf/loca outlines,
 * composite glyphs, cmap formats 4 and 12, scaled to the font's pixel size and filled by
 * signed-area coverage. GDI objects (DCs, fonts, bitmaps) are a per-process table; the
 * handles are only numbers to the firmware. Text is drawn transparently (SetBkMode's
 * TRANSPARENT, all xuidll asks for). */
#include <dirent.h>
#include <math.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include "shim.h"

/* ---- TrueType files ---- */

struct font {
    char path[Z_PATH_MAX];
    uint8_t *d;
    uint32_t n;
    char family[64], full[64], typo[64];
    int weight, italic;
    uint32_t glyf, loca, hmtx, cmap, units, long_loca, nhm, nglyphs;
    int asc, desc, gap, win_asc, win_desc, avg_width, max_adv;
};

#define MAX_FONTS 48
static struct font fonts[MAX_FONTS];
static int nfonts = -1;
static pthread_mutex_t flock = PTHREAD_MUTEX_INITIALIZER;

static uint32_t be16(const struct font *f, uint32_t o) { return o + 2 <= f->n ? (uint32_t)f->d[o] << 8 | f->d[o + 1] : 0; }
static int32_t bes16(const struct font *f, uint32_t o) { return (int16_t)be16(f, o); }
static uint32_t be32(const struct font *f, uint32_t o) { return be16(f, o) << 16 | be16(f, o + 2); }

static uint32_t table(const struct font *f, const char *tag) {
    uint32_t k = be16(f, 4);
    for (uint32_t i = 0; i < k; i++)
        if (!memcmp(f->d + 12 + 16 * i, tag, 4))
            return be32(f, 12 + 16 * i + 8);
    return 0;
}

/* A name record (Windows platform, UTF-16BE) as ASCII. */
static void name(const struct font *f, uint32_t id, char *out, size_t size) {
    uint32_t t = table(f, "name"), k = be16(f, t + 2), strings = t + be16(f, t + 4);
    out[0] = 0;
    for (uint32_t i = 0; t && i < k; i++) {
        uint32_t r = t + 6 + 12 * i;
        if (be16(f, r) != 3 || be16(f, r + 6) != id)
            continue;
        uint32_t len = be16(f, r + 8) / 2, off = strings + be16(f, r + 10), j = 0;
        for (; j < len && j < size - 1; j++) {
            uint32_t c = be16(f, off + 2 * j);
            out[j] = c < 0x80 ? (char)c : '?';
        }
        out[j] = 0;
        if (be16(f, r + 4) == 0x409)          /* English (US) when there is one */
            return;
    }
}

static int load(struct font *f) {
    FILE *fp = fopen(f->path, "rb");
    if (!fp)
        return 0;
    fseek(fp, 0, SEEK_END);
    f->n = (uint32_t)ftell(fp);
    fseek(fp, 0, SEEK_SET);
    f->d = malloc(f->n);
    if (!f->d || fread(f->d, 1, f->n, fp) != f->n) {
        fclose(fp);
        free(f->d);
        f->d = 0;
        return 0;
    }
    fclose(fp);
    uint32_t head = table(f, "head"), hhea = table(f, "hhea"), os2 = table(f, "OS/2"), maxp = table(f, "maxp");
    f->glyf = table(f, "glyf"), f->loca = table(f, "loca"), f->hmtx = table(f, "hmtx"), f->cmap = table(f, "cmap");
    if (!head || !hhea || !f->glyf || !f->loca || !f->hmtx || !f->cmap) {
        free(f->d);
        f->d = 0;
        return 0;
    }
    f->units = be16(f, head + 18), f->long_loca = be16(f, head + 50), f->nglyphs = be16(f, maxp + 4);
    f->asc = bes16(f, hhea + 4), f->desc = bes16(f, hhea + 6), f->gap = bes16(f, hhea + 8);
    f->max_adv = be16(f, hhea + 10), f->nhm = be16(f, hhea + 34);
    f->weight = os2 ? be16(f, os2 + 4) : 400;
    f->italic = os2 ? be16(f, os2 + 62) & 1 : 0;
    f->avg_width = os2 ? bes16(f, os2 + 2) : f->max_adv / 2;
    f->win_asc = os2 ? be16(f, os2 + 74) : f->asc;
    f->win_desc = os2 ? be16(f, os2 + 76) : -f->desc;
    name(f, 1, f->family, sizeof f->family);
    name(f, 4, f->full, sizeof f->full);
    name(f, 16, f->typo, sizeof f->typo);
    return 1;
}

static void scan(void) {
    static const uint16_t win[] = {'\\', 'W', 'i', 'n', 'd', 'o', 'w', 's', 0};
    char dir[Z_PATH_MAX];
    nfonts = 0;
    if (!z_host_path(win, dir))
        return;
    DIR *d = opendir(dir);
    struct dirent *e;
    while (d && (e = readdir(d)) && nfonts < MAX_FONTS) {
        size_t len = strlen(e->d_name);
        if (len < 5 || strcasecmp(e->d_name + len - 4, ".ttf"))
            continue;
        struct font *f = &fonts[nfonts];
        snprintf(f->path, sizeof f->path, "%s/%s", dir, e->d_name);
        if (load(f))
            nfonts++;
    }
    if (d)
        closedir(d);
    fprintf(stderr, "zrt: gdi: %d TrueType fonts in \\Windows\n", nfonts);
}

/* The face named (family, full or typographic family name), closest in weight and slant;
 * Zegoe UI, then the first, when none has the name. */
static struct font *pick(const char *face, int weight, int italic) {
    pthread_mutex_lock(&flock);
    if (nfonts < 0)
        scan();
    pthread_mutex_unlock(&flock);
    struct font *best = 0;
    int score = 1 << 30;
    for (int pass = 0; pass < 3 && !best; pass++) {
        const char *want = pass == 0 ? face : pass == 1 ? "Zegoe UI" : 0;
        for (int i = 0; i < nfonts; i++) {
            struct font *f = &fonts[i];
            if (want && strcasecmp(want, f->family) && strcasecmp(want, f->full) && strcasecmp(want, f->typo))
                continue;
            int s = abs(f->weight - weight) + (f->italic != italic) * 1000;
            if (s < score)
                score = s, best = f;
        }
    }
    return best;
}

static uint32_t glyph_of(const struct font *f, uint32_t c) {
    uint32_t sub4 = 0, sub12 = 0, k = be16(f, f->cmap + 2);
    for (uint32_t i = 0; i < k; i++) {
        uint32_t r = f->cmap + 4 + 8 * i, pid = be16(f, r), eid = be16(f, r + 2), o = f->cmap + be32(f, r + 4);
        uint32_t fmt = be16(f, o);
        if (fmt == 12 && (pid == 3 || pid == 0))
            sub12 = o;
        else if (fmt == 4 && (pid == 0 || (pid == 3 && (eid == 1 || eid == 0))))
            sub4 = sub4 ? sub4 : o;
    }
    if (sub12) {
        uint32_t groups = be32(f, sub12 + 12);
        for (uint32_t i = 0; i < groups; i++) {
            uint32_t g = sub12 + 16 + 12 * i, lo = be32(f, g), hi = be32(f, g + 4);
            if (c >= lo && c <= hi)
                return be32(f, g + 8) + (c - lo);
        }
        return 0;
    }
    if (!sub4 || c > 0xffff)
        return 0;
    uint32_t segs = be16(f, sub4 + 6) / 2, ends = sub4 + 14, starts = ends + 2 * segs + 2, deltas = starts + 2 * segs,
             offs = deltas + 2 * segs;
    for (uint32_t i = 0; i < segs; i++) {
        if (c > be16(f, ends + 2 * i))
            continue;
        uint32_t start = be16(f, starts + 2 * i), ro = be16(f, offs + 2 * i);
        if (c < start)
            return 0;
        if (!ro)
            return (c + be16(f, deltas + 2 * i)) & 0xffff;
        uint32_t g = be16(f, offs + 2 * i + ro + 2 * (c - start));
        return g ? (g + be16(f, deltas + 2 * i)) & 0xffff : 0;
    }
    return 0;
}

static void hmetrics(const struct font *f, uint32_t g, int *adv, int *lsb) {
    uint32_t i = g < f->nhm ? g : f->nhm - 1;
    *adv = be16(f, f->hmtx + 4 * i);
    *lsb = g < f->nhm ? bes16(f, f->hmtx + 4 * g + 2) : bes16(f, f->hmtx + 4 * f->nhm + 2 * (g - f->nhm));
}

static uint32_t glyph_at(const struct font *f, uint32_t g, uint32_t *len) {
    if (g >= f->nglyphs)
        return *len = 0;
    uint32_t a = f->long_loca ? be32(f, f->loca + 4 * g) : 2 * be16(f, f->loca + 2 * g);
    uint32_t b = f->long_loca ? be32(f, f->loca + 4 * g + 4) : 2 * be16(f, f->loca + 2 * g + 2);
    *len = b > a ? b - a : 0;
    return f->glyf + a;
}

/* ---- outlines into lines, lines into coverage ---- */

struct canvas {
    float *acc;
    int w, h;
    float m[6];                               /* font units -> pixels: x' = a x + b y + c, y' = d x + e y + f */
};

static void line(struct canvas *c, float x0, float y0, float x1, float y1) {
    if (y0 == y1)
        return;
    float dir = 1;
    if (y0 > y1) {
        float t = x0; x0 = x1; x1 = t;
        t = y0; y0 = y1; y1 = t;
        dir = -1;
    }
    float dxdy = (x1 - x0) / (y1 - y0), x = x0;
    if (y0 < 0)
        x -= y0 * dxdy;
    int ys = y0 < 0 ? 0 : (int)y0, ye = (int)ceilf(y1) < c->h ? (int)ceilf(y1) : c->h;
    for (int y = ys; y < ye; y++) {
        float dy = fminf((float)y + 1, y1) - fmaxf((float)y, y0), xn = x + dxdy * dy, d = dy * dir;
        float a = fminf(x, xn), b = fmaxf(x, xn);
        a = fminf(fmaxf(a, 0), (float)c->w - 0.001f), b = fminf(fmaxf(b, 0), (float)c->w - 0.001f);
        float *row = c->acc + (size_t)y * c->w;
        int ai = (int)floorf(a), bi = (int)ceilf(b);
        if (bi <= ai + 1) {
            float mid = 0.5f * (a + b) - (float)ai;
            row[ai] += d - d * mid;
            row[ai + 1] += d * mid;
        } else {
            float s = 1 / (b - a), af = a - (float)ai, a0 = 0.5f * s * (1 - af) * (1 - af);
            float bf = b - (float)bi + 1, am = 0.5f * s * bf * bf;
            row[ai] += d * a0;
            if (bi == ai + 2)
                row[ai + 1] += d * (1 - a0 - am);
            else {
                float a1 = s * (1.5f - af);
                row[ai + 1] += d * (a1 - a0);
                for (int i = ai + 2; i < bi - 1; i++)
                    row[i] += d * s;
                float a2 = a1 + (float)(bi - ai - 3) * s;
                row[bi - 1] += d * (1 - a2 - am);
            }
            row[bi] += d * am;
        }
        x = xn;
    }
}

static void map(const float *m, float x, float y, float *ox, float *oy) {
    *ox = m[0] * x + m[1] * y + m[2];
    *oy = m[3] * x + m[4] * y + m[5];
}

static void quad(struct canvas *c, float x0, float y0, float cx, float cy, float x1, float y1) {
    float dd = fabsf(x0 - 2 * cx + x1) + fabsf(y0 - 2 * cy + y1);
    int n = 1 + (int)sqrtf(dd * 4);
    if (n > 24)
        n = 24;
    float px = x0, py = y0;
    for (int i = 1; i <= n; i++) {
        float t = (float)i / n, u = 1 - t, nx = u * u * x0 + 2 * u * t * cx + t * t * x1,
              ny = u * u * y0 + 2 * u * t * cy + t * t * y1;
        line(c, px, py, nx, ny);
        px = nx, py = ny;
    }
}

static void outline(struct canvas *c, const struct font *f, uint32_t g, const float *m, int depth) {
    uint32_t len, o = glyph_at(f, g, &len);
    if (!len || depth > 8)
        return;
    int contours = bes16(f, o);
    if (contours < 0) {                       /* composite: each component placed by its own matrix */
        uint32_t p = o + 10, flags;
        do {
            flags = be16(f, p);
            uint32_t sub = be16(f, p + 2);
            p += 4;
            float dx, dy, a = 1, b = 0, cc = 0, d = 1;
            if (flags & 1)
                dx = (float)bes16(f, p), dy = (float)bes16(f, p + 2), p += 4;
            else
                dx = (float)(int8_t)f->d[p], dy = (float)(int8_t)f->d[p + 1], p += 2;
            if (flags & 8)
                a = d = (float)bes16(f, p) / 16384, p += 2;
            else if (flags & 0x40)
                a = (float)bes16(f, p) / 16384, d = (float)bes16(f, p + 2) / 16384, p += 4;
            else if (flags & 0x80)
                a = (float)bes16(f, p) / 16384, b = (float)bes16(f, p + 2) / 16384, cc = (float)bes16(f, p + 4) / 16384,
                d = (float)bes16(f, p + 6) / 16384, p += 8;
            if (!(flags & 2))
                dx = dy = 0;                  /* point-matched placement: not used by these fonts */
            float n[6] = {m[0] * a + m[1] * b, m[0] * cc + m[1] * d, m[0] * dx + m[1] * dy + m[2],
                          m[3] * a + m[4] * b, m[3] * cc + m[4] * d, m[3] * dx + m[4] * dy + m[5]};
            outline(c, f, sub, n, depth + 1);
        } while (flags & 0x20);
        return;
    }
    uint32_t ends = o + 10, np = contours ? be16(f, ends + 2 * (contours - 1)) + 1 : 0;
    uint32_t p = ends + 2 * contours;
    p += 2 + be16(f, p);                      /* instructions */
    if (np > 4096)
        return;
    uint8_t *fl = malloc(np);
    float *xs = malloc(sizeof(float) * np), *ys = malloc(sizeof(float) * np);
    for (uint32_t i = 0; i < np;) {
        uint8_t v = f->d[p++];
        uint32_t rep = v & 8 ? f->d[p++] : 0;
        for (uint32_t k = 0; k <= rep && i < np; k++)
            fl[i++] = v;
    }
    int v = 0;
    for (uint32_t i = 0; i < np; i++) {
        if (fl[i] & 2)
            v += fl[i] & 0x10 ? f->d[p] : -f->d[p], p++;
        else if (!(fl[i] & 0x10))
            v += bes16(f, p), p += 2;
        xs[i] = (float)v;
    }
    v = 0;
    for (uint32_t i = 0; i < np; i++) {
        if (fl[i] & 4)
            v += fl[i] & 0x20 ? f->d[p] : -f->d[p], p++;
        else if (!(fl[i] & 0x20))
            v += bes16(f, p), p += 2;
        ys[i] = (float)v;
    }
    for (uint32_t i = 0; i < np; i++)
        map(m, xs[i], ys[i], &xs[i], &ys[i]);
    uint32_t first = 0;
    for (int k = 0; k < contours; k++) {
        uint32_t last = be16(f, ends + 2 * k), cnt = last - first + 1;
        if (last >= np || last < first)
            break;
        /* start on an on-curve point, or between two off-curve ones */
        float sx, sy;
        uint32_t s = first;
        while (s <= last && !(fl[s] & 1))
            s++;
        if (s > last)
            sx = (xs[first] + xs[first + (cnt > 1)]) / 2, sy = (ys[first] + ys[first + (cnt > 1)]) / 2, s = first;
        else
            sx = xs[s], sy = ys[s];
        float px = sx, py = sy, cx = 0, cy = 0;
        int have = 0;
        for (uint32_t j = 1; j <= cnt; j++) {
            uint32_t i = first + (s - first + j) % cnt;
            float x = xs[i], y = ys[i];
            if (fl[i] & 1) {
                if (have)
                    quad(c, px, py, cx, cy, x, y);
                else
                    line(c, px, py, x, y);
                px = x, py = y, have = 0;
            } else {
                if (have) {
                    float mx = (cx + x) / 2, my = (cy + y) / 2;
                    quad(c, px, py, cx, cy, mx, my);
                    px = mx, py = my;
                }
                cx = x, cy = y, have = 1;
            }
        }
        if (have)
            quad(c, px, py, cx, cy, sx, sy);
        else
            line(c, px, py, sx, sy);
        first = last + 1;
    }
    free(fl);
    free(xs);
    free(ys);
}

/* ---- GDI objects ---- */

enum { G_DC = 1, G_FONT, G_BITMAP };

struct gobj {
    int kind;
    /* DC */
    uint32_t font, bitmap, color;
    int bk;
    /* font */
    struct font *f;
    float scale;                              /* pixels per font unit */
    int asc, desc, em, weight, italic;
    struct font *link[4];                     /* the faces linked to it, in order (links()) */
    int nlink;
    uint8_t logfont[92];
    /* bitmap */
    uint32_t bits, w, h, dib;
};

#define MAX_G 1024
#define G_LO 0x47440000u                      /* "GD": GDI handles, well away from kernel ones */
static struct gobj *g[MAX_G];
static pthread_mutex_t glk = PTHREAD_MUTEX_INITIALIZER;
static uint32_t stock_font, stock_bitmap;

static uint32_t gnew(struct gobj *o) {
    pthread_mutex_lock(&glk);
    for (int i = 1; i < MAX_G; i++)
        if (!g[i]) {
            g[i] = o;
            pthread_mutex_unlock(&glk);
            return G_LO + i;
        }
    pthread_mutex_unlock(&glk);
    fprintf(stderr, "zrt: gdi: more than %d objects\n", MAX_G);
    free(o);
    return 0;
}

static struct gobj *gget(uint32_t h, int kind) {
    uint32_t i = h - G_LO;
    struct gobj *o = 0;
    pthread_mutex_lock(&glk);
    if (i < MAX_G && g[i] && (!kind || g[i]->kind == kind))
        o = g[i];
    pthread_mutex_unlock(&glk);
    return o;
}

static void gfree(uint32_t h) {
    uint32_t i = h - G_LO;
    struct gobj *o = 0;
    pthread_mutex_lock(&glk);
    if (i < MAX_G && g[i])
        o = g[i], g[i] = 0;
    pthread_mutex_unlock(&glk);
    if (o && o->kind == G_BITMAP && o->bits)
        z_free(o->bits);
    free(o);
}

static uint32_t new_bitmap(uint32_t w, uint32_t h, int dib) {
    struct gobj *o = calloc(1, sizeof *o);
    o->kind = G_BITMAP, o->w = w ? w : 1, o->h = h ? h : 1, o->dib = dib;
    o->bits = z_calloc(o->w * o->h * 4);
    if (!o->bits) {
        free(o);
        return 0;
    }
    return gnew(o);
}

static uint32_t create_font(const uint8_t *lf);

static void stock_init(void) {
    uint8_t lf[92] = {0};
    lf[0] = (uint8_t)-16, lf[1] = lf[2] = lf[3] = 0xff;   /* lfHeight -16 */
    stock_font = create_font(lf);
    stock_bitmap = new_bitmap(1, 1, 0);
}

static void stock(void) {
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    pthread_once(&once, stock_init);
}

static uint32_t new_dc(void) {
    stock();
    struct gobj *o = calloc(1, sizeof *o);
    o->kind = G_DC, o->font = stock_font, o->bitmap = stock_bitmap, o->color = 0, o->bk = 2;
    return gnew(o);
}

uint32_t shim_GetDC(uint32_t hwnd) { return new_dc(); }
uint32_t shim_CreateCompatibleDC(uint32_t dc) { return new_dc(); }
uint32_t shim_ReleaseDC(uint32_t hwnd, uint32_t dc) { gfree(dc); return 1; }
uint32_t shim_DeleteDC(uint32_t dc) { gfree(dc); return 1; }

uint32_t shim_DeleteObject(uint32_t h) {
    if (h == stock_font || h == stock_bitmap || !gget(h, 0))
        return h == stock_font || h == stock_bitmap;
    gfree(h);
    return 1;
}

uint32_t shim_SelectObject(uint32_t dc, uint32_t h) {
    struct gobj *d = gget(dc, G_DC), *o = gget(h, 0);
    uint32_t was = 0;
    if (!d || !o)
        return 0;
    if (o->kind == G_FONT)
        was = d->font, d->font = h;
    else if (o->kind == G_BITMAP)
        was = d->bitmap, d->bitmap = h;
    return was;
}

uint32_t shim_SetTextColor(uint32_t dc, uint32_t color) {
    struct gobj *d = gget(dc, G_DC);
    uint32_t was = d ? d->color : 0xffffffff;
    if (d)
        d->color = color;
    return was;
}

uint32_t shim_SetBkMode(uint32_t dc, uint32_t mode) {
    struct gobj *d = gget(dc, G_DC);
    int was = d ? d->bk : 0;
    if (d)
        d->bk = (int)mode;
    return (uint32_t)was;
}

uint32_t shim_CreateCompatibleBitmap(uint32_t dc, uint32_t w, uint32_t h) { return new_bitmap(w, h, 0); }

/* BITMAPINFOHEADER: 32 bits per pixel only (what xuidll asks for); top-down when the
 * height is negative, as xuidll's is. */
uint32_t shim_CreateDIBSection(uint32_t dc, uint32_t bmi, uint32_t usage, uint32_t bits, uint32_t section,
                               uint32_t offset) {
    int32_t w = (int32_t)U32(bmi)[1], h = (int32_t)U32(bmi)[2];
    uint32_t bpp = ((uint16_t *)Z_MEM(bmi))[7];
    if (bpp != 32 || w <= 0 || !h) {
        fprintf(stderr, "zrt: gdi: CreateDIBSection(%dx%d, %u bits): only 32-bit top-down\n", w, h, bpp);
        return 0;
    }
    uint32_t r = new_bitmap((uint32_t)w, (uint32_t)abs(h), 1);
    if (r && bits)
        U32(bits)[0] = gget(r, G_BITMAP)->bits;
    return r;
}

/* BITMAP {bmType, bmWidth, bmHeight, bmWidthBytes, bmPlanes:16, bmBitsPixel:16, bmBits}; a
 * font's LOGFONTW. */
uint32_t shim_GetObjectW(uint32_t h, uint32_t n, uint32_t out) {
    struct gobj *o = gget(h, 0);
    if (!o)
        return 0;
    if (o->kind == G_BITMAP) {
        if (!out)
            return 24;
        if (n < 24)
            return 0;
        uint32_t v[6] = {0, o->w, o->h, o->w * 4, 1 | 32u << 16, o->bits};
        memcpy(Z_MEM(out), v, 24);
        return 24;
    }
    if (o->kind == G_FONT) {
        if (!out)
            return 92;
        uint32_t k = n < 92 ? n : 92;
        memcpy(Z_MEM(out), o->logfont, k);
        return k;
    }
    return 0;
}

/* Font linking, as WinCE's GDI does it: a character the font lacks is drawn from the faces
 * linked to its face name, the first that has it, at the same em. The firmware's registry
 * links each face it uses (HKLM\SOFTWARE\Microsoft\FontLink\SystemLink: the six Zegoe UI
 * weights, Arial, Verdana, Georgia, Times New Roman, Courier New) to the same two,
 * "\Windows\MeiryoForZune.ttf,Meiryo for Zune;\Windows\MalgunForZune.ttf,Malgun For Zune":
 * Japanese and Chinese, then Korean. Without it such names drew as boxes (1035). */
static void links(struct gobj *o, const char *face) {
    static const char *key = "SOFTWARE\\Microsoft\\FontLink\\SystemLink";
    char v[512];
    if (!z_reg_string(key, face, v, sizeof v) && !z_reg_string(key, o->f->full, v, sizeof v)
        && !z_reg_string(key, o->f->family, v, sizeof v))
        return;
    for (char *s = v; *s && o->nlink < 4;) {   /* "FILE,FACE;FILE,FACE": by the file's name */
        char *end = s + strcspn(s, ";");
        int last = !*end;
        *end = 0;
        s[strcspn(s, ",")] = 0;
        const char *file = strrchr(s, '\\') ? strrchr(s, '\\') + 1 : s;
        for (int i = 0; i < nfonts; i++)
            if (&fonts[i] != o->f && !strcasecmp(strrchr(fonts[i].path, '/') + 1, file)) {
                o->link[o->nlink++] = &fonts[i];
                break;
            }
        if (last)
            break;
        s = end + 1;
    }
}

/* The face, glyph and scale that draw character C in font O: its own, else the first linked
 * face that has it (scaled to the font's em), else its own .notdef. */
static const struct font *face_for(const struct gobj *o, uint32_t c, uint32_t *gl, float *scale) {
    *gl = glyph_of(o->f, c), *scale = o->scale;
    for (int i = 0; !*gl && c >= 0x80 && i < o->nlink; i++)
        if ((*gl = glyph_of(o->link[i], c))) {
            *scale = o->scale * (float)o->f->units / (float)o->link[i]->units;
            return o->link[i];
        }
    return o->f;
}

/* LOGFONTW: lfHeight (negative: the em in pixels; positive: the cell), lfWeight at 16,
 * lfItalic at 20, lfFaceName at 28. */
static uint32_t create_font(const uint8_t *lf) {
    int32_t height;
    memcpy(&height, lf, 4);
    int32_t weight;
    memcpy(&weight, lf + 16, 4);
    char face[33];
    for (int i = 0; i < 32; i++) {
        uint16_t c = (uint16_t)(lf[28 + 2 * i] | lf[29 + 2 * i] << 8);
        face[i] = c < 0x80 ? (char)c : '?';
        if (!c)
            break;
    }
    face[32] = 0;
    struct font *f = pick(face, weight ? weight : 400, lf[20] != 0);
    if (!f)
        return 0;
    struct gobj *o = calloc(1, sizeof *o);
    o->kind = G_FONT, o->f = f, o->weight = f->weight, o->italic = f->italic;
    memcpy(o->logfont, lf, 92);
    if (!height)
        height = -12;
    o->scale = height < 0 ? (float)-height / f->units : (float)height / (f->win_asc + f->win_desc);
    o->asc = (int)ceilf(f->win_asc * o->scale - 0.25f);
    o->desc = (int)ceilf(f->win_desc * o->scale - 0.25f);
    o->em = (int)lroundf(f->units * o->scale);
    links(o, face);
    return gnew(o);
}

uint32_t shim_CreateFontIndirectW(uint32_t lf) {
    static int told;
    uint32_t h = create_font(Z_MEM(lf));
    struct gobj *o = gget(h, G_FONT);
    if (told++ < 12 && o) {
        char face[33] = "";
        for (int i = 0; i < 32 && W16(lf + 28)[i]; i++)
            face[i] = W16(lf + 28)[i] < 0x80 ? (char)W16(lf + 28)[i] : '?';
        fprintf(stderr, "zrt: gdi: font \"%s\" %d px, weight %u -> %s (%s), %d linked%s%s\n", face, (int)U32(lf)[0],
                U32(lf)[4], o->f->full, strrchr(o->f->path, '/') + 1, o->nlink, o->nlink ? " from " : "",
                o->nlink ? o->link[0]->full : "");
    }
    return h;
}

/* TEXTMETRICW: 11 LONGs, then tmFirstChar..tmBreakChar (WCHAR), tmItalic, tmUnderlined,
 * tmStruckOut, tmPitchAndFamily, tmCharSet. */
uint32_t shim_GetTextMetricsW(uint32_t dc, uint32_t tm) {
    struct gobj *d = gget(dc, G_DC), *o = d ? gget(d->font, G_FONT) : 0;
    if (!o)
        return 0;
    const struct font *f = o->f;
    int ext = (int)lroundf((float)(f->asc - f->desc + f->gap - f->win_asc - f->win_desc) * o->scale);
    int32_t v[11] = {o->asc + o->desc, o->asc, o->desc, o->asc + o->desc - o->em, ext > 0 ? ext : 0,
                     (int)lroundf(f->avg_width * o->scale), (int)ceilf(f->max_adv * o->scale), o->weight, 0, 96, 96};
    uint8_t *p = Z_MEM(tm);
    memset(p, 0, 60);
    memcpy(p, v, sizeof v);
    uint16_t ch[4] = {0x20, 0xfffc, 0x1f, 0x20};
    memcpy(p + 44, ch, sizeof ch);
    p[52] = (uint8_t)o->italic;
    p[55] = 0x06 | 0x20;                      /* TMPF_VECTOR | TMPF_TRUETYPE, FF_SWISS */
    return 1;
}

/* A glyph's box in pixels, x from the pen and y up from the baseline. */
static void box(const struct font *f, float scale, uint32_t gl, int *x0, int *x1, int *adv) {
    int a, lsb;
    hmetrics(f, gl, &a, &lsb);
    *adv = (int)lroundf(a * scale);
    uint32_t len, p = glyph_at(f, gl, &len);
    if (!len) {
        *x0 = *x1 = 0;
        return;
    }
    *x0 = (int)floorf(bes16(f, p + 2) * scale);
    *x1 = (int)ceilf(bes16(f, p + 6) * scale);
}

/* A UTF-16 unit of a string as a character: a surrogate pair is one (its low half is then
 * skipped, *skip 1); a low half alone (xuidll measures and draws a unit at a time) is
 * nothing, so a character beyond the fonts shows one box, not two. 0 for nothing. */
static uint32_t unit(const uint16_t *s, uint32_t i, uint32_t n, int *skip) {
    uint32_t c = s[i];
    *skip = 0;
    if (c >= 0xd800 && c < 0xdc00 && i + 1 < n && s[i + 1] >= 0xdc00 && s[i + 1] < 0xe000) {
        *skip = 1;
        return 0x10000 + ((c - 0xd800) << 10) + (s[i + 1] - 0xdc00);
    }
    return c >= 0xdc00 && c < 0xe000 ? 0 : c;
}

/* ABC {int abcA; UINT abcB; int abcC} per character. */
uint32_t shim_GetCharABCWidths(uint32_t dc, uint32_t first, uint32_t last, uint32_t abc) {
    struct gobj *d = gget(dc, G_DC), *o = d ? gget(d->font, G_FONT) : 0;
    if (!o || last < first)
        return 0;
    for (uint32_t c = first; c <= last; c++) {
        int x0 = 0, x1 = 0, adv = 0;
        uint32_t gl;
        float k;
        if (c < 0xdc00 || c >= 0xe000) {      /* a low surrogate alone: nothing (unit()) */
            const struct font *f = face_for(o, c, &gl, &k);
            box(f, k, gl, &x0, &x1, &adv);
        }
        int32_t v[3] = {x0, x1 - x0, adv - x1};
        memcpy(Z_MEM(abc + 12 * (c - first)), v, 12);
    }
    return 1;
}

/* Text at the drawing scale (glyphs.c): the inked box of what ExtTextOutW just drew, as
 * xuidll reads it (the low byte), and the same text drawn z_scale times bigger over the
 * box, blended the same way. */
static void big(const struct gobj *d, const struct gobj *o, const struct gobj *b, uint32_t x, uint32_t y, uint32_t str,
                uint32_t n, uint32_t dx, const uint8_t *before) {
    const uint32_t *px = U32(b->bits);
    int x0 = (int)b->w, y0 = (int)b->h, x1 = -1, y1 = -1;
    for (int r = 0; r < (int)b->h; r++)
        for (int k = 0; k < (int)b->w; k++)
            if ((uint8_t)px[(size_t)r * b->w + k] != before[(size_t)r * b->w + k]) {
                if (k < x0) x0 = k;
                if (k > x1) x1 = k;
                if (r < y0) y0 = r;
                if (r > y1) y1 = r;
            }
    if (x1 < 0)
        return;
    int bw = x1 - x0 + 1, bh = y1 - y0 + 1, hw = (int)ceilf(bw * z_scale) + 1, hh = (int)ceilf(bh * z_scale) + 1;
    uint8_t *lo = malloc((size_t)bw * bh), *hi = malloc((size_t)hw * hh);
    struct canvas c = {calloc((size_t)hw * hh + 2, sizeof(float)), hw, hh, {0}};
    if (!lo || !hi || !c.acc) {
        free(lo), free(hi), free(c.acc);
        return;
    }
    for (int r = 0; r < bh; r++)
        for (int k = 0; k < bw; k++)
            lo[(size_t)r * bw + k] = (uint8_t)px[(size_t)(y0 + r) * b->w + x0 + k];
    float s = z_scale, pen = (float)(int32_t)x, base = (float)((int32_t)y + o->asc);
    for (uint32_t i = 0; i < n; i++) {
        int skip, g0, g1, adv = 0;
        uint32_t ch = unit(W16(str), i, n, &skip), gl;
        float k;
        if (ch) {
            const struct font *f = face_for(o, ch, &gl, &k);
            box(f, k, gl, &g0, &g1, &adv);
            float m[6] = {k * s, 0, (pen - (float)x0) * s, 0, -k * s, (base - (float)y0) * s};
            outline(&c, f, gl, m, 0);
        }
        pen += dx ? (float)(int32_t)U32(dx)[i] + (skip ? (float)(int32_t)U32(dx)[i + 1] : 0) : (float)adv;
        i += skip;
    }
    float t = (float)(d->color >> 16 & 0xff), acc = 0;   /* the low byte: COLORREF's blue */
    for (int r = 0; r < hh; r++)
        for (int k = 0; k < hw; k++) {
            acc += c.acc[(size_t)r * hw + k];
            int lr = y0 + (int)(r / s), lk = x0 + (int)(k / s);
            float u = lr < (int)b->h && lk < (int)b->w ? before[(size_t)lr * b->w + lk] : 0, cov = fminf(fabsf(acc), 1);
            hi[(size_t)r * hw + k] = (uint8_t)lroundf(u + (t - u) * cov);
        }
    free(c.acc);
    z_glyph_drawn(lo, bw, bh, hi, hw, hh);
}

/* Glyphs drawn with the pen at (x, y), the top of the cell (TA_TOP), into the DC's bitmap
 * in its text color, blended over what's there. */
uint32_t shim_ExtTextOutW(uint32_t dc, uint32_t x, uint32_t y, uint32_t opts, uint32_t rect, uint32_t str, uint32_t n,
                          uint32_t dx) {
    struct gobj *d = gget(dc, G_DC), *o = d ? gget(d->font, G_FONT) : 0, *b = d ? gget(d->bitmap, G_BITMAP) : 0;
    if (!o || !b)
        return 0;
    struct canvas c = {calloc((size_t)b->w * b->h + 2, sizeof(float)), (int)b->w, (int)b->h, {0}};
    if (!c.acc)
        return 0;
    float pen = (float)(int32_t)x, base = (float)((int32_t)y + o->asc);
    for (uint32_t i = 0; i < n; i++) {
        int skip, x0, x1, adv = 0;
        uint32_t ch = unit(W16(str), i, n, &skip), gl;
        float k;
        if (ch) {
            const struct font *f = face_for(o, ch, &gl, &k);
            box(f, k, gl, &x0, &x1, &adv);
            float m[6] = {k, 0, pen, 0, -k, base};
            outline(&c, f, gl, m, 0);
        }
        pen += dx ? (float)(int32_t)U32(dx)[i] + (skip ? (float)(int32_t)U32(dx)[i + 1] : 0) : (float)adv;
        i += skip;
    }
    uint32_t *px = U32(b->bits), col = d->color;
    uint8_t *before = z_scale != 1 ? malloc((size_t)b->w * b->h) : 0;   /* the low bytes, for big() */
    for (size_t i = 0; before && i < (size_t)b->w * b->h; i++)
        before[i] = (uint8_t)px[i];
    float acc = 0;
    for (size_t i = 0; i < (size_t)b->w * b->h; i++) {
        acc += c.acc[i];
        float cov = fminf(fabsf(acc), 1);
        if (cov <= 0)
            continue;
        uint32_t was = px[i], out = 0;
        for (int k = 0; k < 3; k++) {         /* COLORREF 0x00BBGGRR into BGRA memory */
            float t = (float)(col >> (8 * k) & 0xff), u = (float)(was >> (8 * (2 - k)) & 0xff);
            out |= (uint32_t)lroundf(u + (t - u) * cov) << (8 * (2 - k));
        }
        px[i] = out | 0xff000000u;
    }
    static int told;
    if (told++ < 4) {
        unsigned inked = 0;
        for (size_t i = 0; i < (size_t)b->w * b->h; i++)
            inked += (px[i] & 0xff) != 0;
        fprintf(stderr, "zrt: gdi: ExtTextOutW(U+%04x) at %d,%d: %u of %ux%u pixels inked\n", n ? W16(str)[0] : 0,
                (int32_t)x, (int32_t)y, inked, b->w, b->h);
    }
    free(c.acc);
    if (before)
        big(d, o, b, x, y, str, n, dx, before);
    free(before);
    return 1;
}
