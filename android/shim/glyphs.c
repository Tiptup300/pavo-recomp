/* Text at the drawing scale (ZSCALE, egl.c). xuidll draws each glyph with ExtTextOutW
 * (gdi_text.c), copies the ink into an alpha atlas it keeps in memory and uploads the
 * changed rows (glTexImage2D of 128x128 or 256x256 GL_ALPHA, then glTexSubImage2D strips the
 * atlas's width). Its quads sample the atlas by its own size, so a texture z_scale times
 * bigger draws the same text with z_scale times the detail.
 *
 * gdi_text.c hands over each glyph twice, as drawn (the low byte of the inked box, what
 * xuidll copies) and drawn again at the scale. Each alpha atlas gets a big twin: the
 * pixels an upload changes are enlarged into it, then every waiting glyph found in the
 * changed pixels (byte for byte, with nothing inked around it) is replaced by its big
 * drawing. The firmware sees its own sizes throughout. */
#include <GLES2/gl2.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "shim.h"

struct glyph { int bw, bh, hw, hh; uint8_t *lo, *hi; };

#define MAX_WAITING 96
static struct glyph waiting[MAX_WAITING];
static int nwaiting;

struct atlas { GLuint tex; int w, h, hw, hh; uint8_t *lo, *hi; };

#define MAX_ATLAS 16
static struct atlas atlases[MAX_ATLAS];
static pthread_mutex_t lk = PTHREAD_MUTEX_INITIALIZER;
static unsigned found, missed;

/* A low pixel's first column (or row) in the big twin. */
static int big(int v) { return (int)(v * z_scale); }

void z_glyph_drawn(uint8_t *lo, int bw, int bh, uint8_t *hi, int hw, int hh) {
    pthread_mutex_lock(&lk);
    if (nwaiting == MAX_WAITING) {          /* the oldest was never uploaded */
        free(waiting[0].lo), free(waiting[0].hi);
        memmove(waiting, waiting + 1, sizeof *waiting * --nwaiting);
        missed++;
    }
    waiting[nwaiting++] = (struct glyph){bw, bh, hw, hh, lo, hi};
    pthread_mutex_unlock(&lk);
}

static GLuint bound(void) {
    GLint t = 0;
    glGetIntegerv(GL_TEXTURE_BINDING_2D, &t);
    return (GLuint)t;
}

static struct atlas *find(GLuint tex) {
    for (int i = 0; i < MAX_ATLAS; i++)
        if (atlases[i].tex == tex && tex)
            return &atlases[i];
    return 0;
}

static void drop(struct atlas *a) {
    free(a->lo), free(a->hi);
    memset(a, 0, sizeof *a);
}

void z_glyph_deleted(GLuint tex) {
    pthread_mutex_lock(&lk);
    struct atlas *a = find(tex);
    if (a)
        drop(a);
    pthread_mutex_unlock(&lk);
}

/* Is glyph g at (x, y) in the atlas, with no ink in the ring around it? */
static int at(const struct atlas *a, const struct glyph *g, int x, int y) {
    for (int r = 0; r < g->bh; r++)
        if (memcmp(a->lo + (size_t)(y + r) * a->w + x, g->lo + (size_t)r * g->bw, (size_t)g->bw))
            return 0;
    for (int r = y - 1; r <= y + g->bh; r++) {
        if (r < 0 || r >= a->h)
            continue;
        int edge = r < y || r == y + g->bh;
        for (int c = x - 1; c <= x + g->bw; c++)
            if (c >= 0 && c < a->w && (edge || c == x - 1 || c == x + g->bw) && a->lo[(size_t)r * a->w + c])
                return 0;
    }
    return 1;
}

static void paste(struct atlas *a, const struct glyph *g, int x, int y) {
    int x0 = big(x), y0 = big(y), x1 = big(x + g->bw), y1 = big(y + g->bh);
    if (x1 > a->hw) x1 = a->hw;
    if (y1 > a->hh) y1 = a->hh;
    for (int r = y0; r < y1; r++)
        for (int c = x0; c < x1; c++) {
            int gr = r - y0, gc = c - x0;
            a->hi[(size_t)r * a->hw + c] = gr < g->hh && gc < g->hw ? g->hi[(size_t)gr * g->hw + gc] : 0;
        }
}

/* The rows y..y+h (all x..x+w of them changed or not) from the firmware's pixels. */
static void update(struct atlas *a, int x, int y, int w, int h, const uint8_t *px, int stride) {
    int cx0 = a->w, cy0 = a->h, cx1 = -1, cy1 = -1;
    for (int r = 0; r < h; r++)
        for (int c = 0; c < w; c++) {
            int X = x + c, Y = y + r;
            uint8_t v = px[(size_t)r * stride + c];
            if (a->lo[(size_t)Y * a->w + X] == v)
                continue;
            a->lo[(size_t)Y * a->w + X] = v;
            for (int hr = big(Y); hr < big(Y + 1); hr++)
                memset(a->hi + (size_t)hr * a->hw + big(X), v, (size_t)(big(X + 1) - big(X)));
            if (X < cx0) cx0 = X;
            if (X > cx1) cx1 = X;
            if (Y < cy0) cy0 = Y;
            if (Y > cy1) cy1 = Y;
        }
    if (cx1 < 0)
        return;
    for (int i = 0; i < nwaiting;) {
        struct glyph *g = &waiting[i];
        int hits = 0;
        for (int Y = cy0; Y + g->bh - 1 <= cy1; Y++)
            for (int X = cx0; X + g->bw - 1 <= cx1; X++)
                if (at(a, g, X, Y))
                    paste(a, g, X, Y), hits++;
        if (!hits) {
            i++;
            continue;
        }
        found++;
        free(g->lo), free(g->hi);
        memmove(g, g + 1, sizeof *g * (size_t)(--nwaiting - i));
    }
}

static void upload_rows(const struct atlas *a, int y, int h) {
    int y0 = big(y), y1 = y + h >= a->h ? a->hh : big(y + h);
    GLint was = 4;
    glGetIntegerv(GL_UNPACK_ALIGNMENT, &was);
    glPixelStorei(GL_UNPACK_ALIGNMENT, 1);
    glTexSubImage2D(GL_TEXTURE_2D, 0, 0, y0, a->hw, y1 - y0, GL_ALPHA, GL_UNSIGNED_BYTE, a->hi + (size_t)y0 * a->hw);
    glPixelStorei(GL_UNPACK_ALIGNMENT, was);
}

/* glTexImage2D: 1 when it was an alpha atlas, made here at the scale. */
int z_glyph_image(uint32_t level, uint32_t fmt, uint32_t w, uint32_t h, const uint8_t *px, int stride) {
    if (z_scale == 1)
        return 0;
    GLuint tex = bound();
    pthread_mutex_lock(&lk);
    struct atlas *a = find(tex);
    if (level || fmt != GL_ALPHA || w < 32 || h < 32) {
        if (a && !level)
            drop(a);
        pthread_mutex_unlock(&lk);
        return 0;
    }
    if (!a)
        for (int i = 0; i < MAX_ATLAS && !a; i++)
            if (!atlases[i].tex)
                a = &atlases[i];
    if (!a) {
        pthread_mutex_unlock(&lk);
        fprintf(stderr, "zrt: glyphs: more than %d atlases\n", MAX_ATLAS);
        return 0;
    }
    free(a->lo), free(a->hi);
    a->tex = tex, a->w = (int)w, a->h = (int)h, a->hw = big((int)w), a->hh = big((int)h);
    a->lo = calloc((size_t)a->w * a->h, 1);
    a->hi = calloc((size_t)a->hw * a->hh, 1);
    glTexImage2D(GL_TEXTURE_2D, 0, GL_ALPHA, a->hw, a->hh, 0, GL_ALPHA, GL_UNSIGNED_BYTE, 0);
    if (px) {
        update(a, 0, 0, a->w, a->h, px, stride);
        upload_rows(a, 0, a->h);
    } else
        upload_rows(a, 0, a->h);
    static int told;
    if (told++ < 4)
        fprintf(stderr, "zrt: glyphs: atlas %u, %ux%u drawn %dx%d\n", tex, w, h, a->hw, a->hh);
    pthread_mutex_unlock(&lk);
    return 1;
}

/* glTexSubImage2D: 1 when it went to an atlas. */
int z_glyph_subimage(uint32_t level, uint32_t x, uint32_t y, uint32_t w, uint32_t h, uint32_t fmt,
                     const uint8_t *px, int stride) {
    if (z_scale == 1 || level || fmt != GL_ALPHA || !px)
        return 0;
    GLuint tex = bound();
    pthread_mutex_lock(&lk);
    struct atlas *a = find(tex);
    if (!a || x + w > (uint32_t)a->w || y + h > (uint32_t)a->h) {
        pthread_mutex_unlock(&lk);
        return 0;
    }
    update(a, (int)x, (int)y, (int)w, (int)h, px, stride);
    upload_rows(a, (int)y, (int)h);
    static unsigned uploads;
    if (++uploads % 64 == 1)
        fprintf(stderr, "zrt: glyphs: %u uploads, %u glyphs drawn big, %u never found, %d waiting\n", uploads, found,
                missed, nwaiting);
    pthread_mutex_unlock(&lk);
    return 1;
}
