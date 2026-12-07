/* EGL over Android's (PLAN.md step 6). zd3d is the only caller: per device a display, a
 * config, a window surface and a context (FUN_4193b6a0), made current on the thread that
 * draws.
 *
 * EGL's objects are host pointers, so each one the firmware sees is a made-up handle from
 * Z_EGL_LO up, an index into a table. There's no window on the screen (the PC runs the
 * emulator headless, and a phone build will draw into an Android surface later): a window
 * surface is a pbuffer of the window's client size, and eglSwapBuffers reads the frame back
 * and writes some of them as PPM pictures into the working folder, per process P (gemstone,
 * services) and window surface S: P-sS-NNNN.ppm for frames 1, 2, 4, 8, ... and P-sS-last.ppm
 * every 32 frames, which tools/zrun.py fetches.
 *
 * Under the host app (android/host, Firmware.kt) ZSCREEN names a file the app maps too:
 * each gemstone frame goes there (screen_show), and the app draws it in its window.
 *
 * A video plays under gemstone's frame, as on an overlay plane: gemstone clears to
 * transparent black (clear color 0) and draws its controls over the picture. The video
 * layer is screen-sized and in shared memory, since the player (dshow.c) is services.exe's
 * and the frame gemstone.exe's: gemstone's frame is kept there too, and whichever side has
 * something new (a swap, a video frame) blends the frame over the picture into the screen
 * file and the step frames. */
#include <EGL/egl.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>
#include <GLES2/gl2.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "shim.h"

#define MAX_EGL 64

enum { E_DISPLAY = 1, E_CONFIG, E_SURFACE, E_CONTEXT };

static struct { int kind; void *p; int w, h; unsigned frames; } egl[MAX_EGL];
static pthread_mutex_t elock = PTHREAD_MUTEX_INITIALIZER;
static EGLint last_error = EGL_SUCCESS;   /* an error the shim itself found */

static uint32_t put(int kind, void *p, int w, int h) {
    if (!p)
        return 0;
    pthread_mutex_lock(&elock);
    int free = -1;
    for (int i = 0; i < MAX_EGL; i++) {
        if (egl[i].kind == kind && egl[i].p == p) {
            pthread_mutex_unlock(&elock);
            return Z_EGL_LO + i + 1;
        }
        if (!egl[i].kind && free < 0)
            free = i;
    }
    if (free >= 0)
        egl[free].kind = kind, egl[free].p = p, egl[free].w = w, egl[free].h = h, egl[free].frames = 0;
    pthread_mutex_unlock(&elock);
    if (free < 0) {
        fprintf(stderr, "zrt: egl: more than %d objects\n", MAX_EGL);
        return 0;
    }
    return Z_EGL_LO + free + 1;
}

static void *get(uint32_t h, int kind) {
    uint32_t i = h - Z_EGL_LO - 1;
    void *p = 0;
    pthread_mutex_lock(&elock);
    if (i < MAX_EGL && egl[i].kind == kind)
        p = egl[i].p;
    pthread_mutex_unlock(&elock);
    return p;
}

static void drop(uint32_t h) {
    uint32_t i = h - Z_EGL_LO - 1;
    pthread_mutex_lock(&elock);
    if (i < MAX_EGL)
        egl[i].kind = 0, egl[i].p = 0;
    pthread_mutex_unlock(&elock);
}

#define DPY(h) ((EGLDisplay)get(h, E_DISPLAY))
#define CFG(h) ((EGLConfig)get(h, E_CONFIG))
#define SURF(h) ((EGLSurface)get(h, E_SURFACE))
#define CTX(h) ((EGLContext)get(h, E_CONTEXT))

uint32_t shim_eglGetDisplay(uint32_t native) {
    return put(E_DISPLAY, eglGetDisplay(EGL_DEFAULT_DISPLAY), 0, 0);
}

uint32_t shim_eglInitialize(uint32_t dpy, uint32_t major, uint32_t minor) {
    EGLint a = 0, b = 0;
    EGLBoolean r = eglInitialize(DPY(dpy), &a, &b);
    if (r) {
        if (major)
            U32(major)[0] = a;
        if (minor)
            U32(minor)[0] = b;
        fprintf(stderr, "zrt: egl: EGL %d.%d, %s\n", a, b, eglQueryString(DPY(dpy), EGL_VENDOR));
    } else
        fprintf(stderr, "zrt: egl: eglInitialize failed (0x%x)\n", eglGetError());
    return r;
}

uint32_t shim_eglTerminate(uint32_t dpy) { return eglTerminate(DPY(dpy)); }
uint32_t shim_eglBindAPI(uint32_t api) { return eglBindAPI(api); }
uint32_t shim_eglReleaseThread(void) { return eglReleaseThread(); }

uint32_t shim_eglGetError(void) {
    EGLint e = __atomic_exchange_n(&last_error, EGL_SUCCESS, __ATOMIC_RELAXED);
    EGLint h = eglGetError();
    return e != EGL_SUCCESS ? e : h;
}

/* The firmware's attribute list, with the surface type a pbuffer instead of a window and
 * 8 bits of alpha at least: the layers (compose) go over each other by the alpha read back,
 * and without it a phone's GPU may give a config whose reads are opaque, so that the HUD's
 * clear (0x00000000) covered everything in black on a Pixel 7. */
uint32_t shim_eglChooseConfig(uint32_t dpy, uint32_t attribs, uint32_t configs, uint32_t size, uint32_t count) {
    EGLint a[64], n = 0, got = 0;
    const uint32_t *f = attribs ? U32(attribs) : 0;
    for (int i = 0; f && f[i] != EGL_NONE && n < 58; i += 2)
        if (f[i] != EGL_SURFACE_TYPE && f[i] != EGL_ALPHA_SIZE)
            a[n++] = f[i], a[n++] = f[i + 1];
    a[n++] = EGL_SURFACE_TYPE, a[n++] = EGL_PBUFFER_BIT;
    a[n++] = EGL_ALPHA_SIZE, a[n++] = 8, a[n] = EGL_NONE;
    EGLConfig c[16];
    EGLint want = size < 16 ? (EGLint)size : 16;
    if (!eglChooseConfig(DPY(dpy), a, configs ? c : 0, configs ? want : 0, &got)) {
        fprintf(stderr, "zrt: egl: eglChooseConfig failed (0x%x)\n", eglGetError());
        return 0;
    }
    for (int i = 0; configs && i < got; i++)
        U32(configs)[i] = put(E_CONFIG, c[i], 0, 0);
    if (configs && got) {
        EGLint r = 0, g = 0, b = 0, al = 0;
        eglGetConfigAttrib(DPY(dpy), c[0], EGL_RED_SIZE, &r);
        eglGetConfigAttrib(DPY(dpy), c[0], EGL_GREEN_SIZE, &g);
        eglGetConfigAttrib(DPY(dpy), c[0], EGL_BLUE_SIZE, &b);
        eglGetConfigAttrib(DPY(dpy), c[0], EGL_ALPHA_SIZE, &al);
        fprintf(stderr, "zrt: egl: config %d of %d: red %d green %d blue %d alpha %d\n", 1, got, r, g, b, al);
    }
    if (count)
        U32(count)[0] = got;
    return 1;
}

uint32_t shim_eglCreateWindowSurface(uint32_t dpy, uint32_t cfg, uint32_t window, uint32_t attribs) {
    int w = 0, h = 0;
    if (!z_window_size(window, &w, &h) || w <= 0 || h <= 0) {
        __atomic_store_n(&last_error, EGL_BAD_NATIVE_WINDOW, __ATOMIC_RELAXED);
        return 0;
    }
    w = z_scaled(w), h = z_scaled(h);        /* at the drawing scale; the firmware's viewport grows in gles.c */
    const EGLint a[] = {EGL_WIDTH, w, EGL_HEIGHT, h, EGL_NONE};
    EGLSurface s = eglCreatePbufferSurface(DPY(dpy), CFG(cfg), a);
    if (s == EGL_NO_SURFACE) {
        fprintf(stderr, "zrt: egl: eglCreatePbufferSurface(%dx%d) failed (0x%x)\n", w, h, eglGetError());
        return 0;
    }
    fprintf(stderr, "zrt: egl: window 0x%x: a %dx%d pbuffer (scale %g)\n", window, w, h, z_scale);
    return put(E_SURFACE, s, w, h);
}

uint32_t shim_eglCreateContext(uint32_t dpy, uint32_t cfg, uint32_t share, uint32_t attribs) {
    EGLint a[16], n = 0;
    const uint32_t *f = attribs ? U32(attribs) : 0;
    for (int i = 0; f && f[i] != EGL_NONE && n < 14; i += 2)
        a[n++] = f[i], a[n++] = f[i + 1];
    a[n] = EGL_NONE;
    EGLContext c = eglCreateContext(DPY(dpy), CFG(cfg), share ? CTX(share) : EGL_NO_CONTEXT, a);
    if (c == EGL_NO_CONTEXT)
        fprintf(stderr, "zrt: egl: eglCreateContext failed (0x%x)\n", eglGetError());
    return put(E_CONTEXT, c, 0, 0);
}

uint32_t shim_eglDestroySurface(uint32_t dpy, uint32_t s) {
    EGLBoolean r = eglDestroySurface(DPY(dpy), SURF(s));
    drop(s);
    return r;
}

uint32_t shim_eglDestroyContext(uint32_t dpy, uint32_t c) {
    EGLBoolean r = eglDestroyContext(DPY(dpy), CTX(c));
    drop(c);
    return r;
}

uint32_t shim_eglMakeCurrent(uint32_t dpy, uint32_t draw, uint32_t read, uint32_t ctx) {
    EGLBoolean r = eglMakeCurrent(DPY(dpy), draw ? SURF(draw) : EGL_NO_SURFACE, read ? SURF(read) : EGL_NO_SURFACE,
                                  ctx ? CTX(ctx) : EGL_NO_CONTEXT);
    if (!r)
        fprintf(stderr, "zrt: egl: eglMakeCurrent failed (0x%x)\n", eglGetError());
    return r;
}

/* gemstone's last frame, kept for a step frame of a screen that stopped changing. */
static uint8_t *last_px;
static int last_w, last_h;
static unsigned last_n, last_s;

/* The drawing scale (ZSCALE, the host app's: the phone's width over the device's 272): the
 * firmware keeps its 272 by 480 screen, while the window surfaces, the screen's viewport
 * and scissor (gles.c) and the layers are that many times bigger, so a phone shows the
 * firmware's shapes at its own resolution rather than stretched. */
float z_scale = 1;

int z_scaled(int v) { return (int)(v * z_scale + 0.5f); }

/* The layers, bottom to top: the picture (opaque), while a video is on; gemstone's last
 * frame; the HUD's last frame (zhud_serv's, in services.exe: the lock screen, the media
 * controllers), which clears to transparent black as gemstone does. RGBA, top row first,
 * LAYER_W by LAYER_H: the screen at the drawing scale. */
static int LAYER_W = 272, LAYER_H = 480;
struct layer {
    pthread_mutex_t lock;
    int on, ui_ok, hud_ok;
    uint32_t px[];                           /* ui, video, hud */
};
static struct layer *layer;
#define LAYER_N ((size_t)LAYER_W * LAYER_H)
#define UI (layer->px)
#define VIDEO (layer->px + LAYER_N)
#define HUD (layer->px + 2 * LAYER_N)

__attribute__((constructor)) static void init_layer(void) {
    const char *s = getenv("ZSCALE");
    if (s && atof(s) >= 1 && atof(s) <= 8)
        z_scale = (float)atof(s);
    const char *t = getenv("ZHEIGHT");       /* a taller screen, as gwes.c's */
    int height = t && atoi(t) >= 480 && atoi(t) <= 1024 ? atoi(t) : 480;
    LAYER_W = z_scaled(272), LAYER_H = z_scaled(height);
    layer = z_shalloc(sizeof *layer + 3 * LAYER_N * 4);
    z_shared_mutex(&layer->lock);
}

void z_layer_size(int *w, int *h) { *w = LAYER_W, *h = LAYER_H; }

/* u (straight alpha) over v (opaque) */
static uint32_t over(uint32_t u, uint32_t v) {
    uint32_t a = u >> 24, r = 0;
    if (a == 255)
        return u;
    if (a == 0)
        return v;
    for (int c = 0; c < 24; c += 8)
        r |= (((u >> c & 255) * a + (v >> c & 255) * (255 - a)) / 255) << c;
    return r | 0xff000000u;
}

/* the layers into one opaque frame, top row first (layer is locked) */
static void compose(uint32_t *out) {
    for (int i = 0; i < LAYER_W * LAYER_H; i++) {
        uint32_t c = layer->on ? VIDEO[i] | 0xff000000u : 0xff000000u;
        if (layer->ui_ok)
            c = layer->on ? over(UI[i], c) : UI[i] | 0xff000000u;
        if (layer->hud_ok)
            c = over(HUD[i], c);
        out[i] = c | 0xff000000u;
    }
}

static void layered(uint8_t *px, int w, int h);

static void write_ppm(const char *name, const uint8_t *px, int w, int h) {
    uint8_t *row = malloc((size_t)w * 3);
    FILE *f = fopen(name, "wb");
    if (f) {
        fprintf(f, "P6\n%d %d\n255\n", w, h);
        for (int y = h - 1; y >= 0; y--) {
            for (int x = 0; x < w; x++)
                memcpy(row + 3 * x, px + 4 * ((size_t)y * w + x), 3);
            fwrite(row, 3, w, f);
        }
        fclose(f);
    }
    free(row);
}

/* The frame about to be shown (RGBA, bottom row first), into px (w * h * 4 bytes). */
static void read_frame(uint8_t *px, int w, int h) {
    GLint fb = 0;
    glGetIntegerv(GL_FRAMEBUFFER_BINDING, &fb);
    if (fb)
        glBindFramebuffer(GL_FRAMEBUFFER, 0);
    glPixelStorei(GL_PACK_ALIGNMENT, 4);
    glReadPixels(0, 0, w, h, GL_RGBA, GL_UNSIGNED_BYTE, px);
    if (fb)
        glBindFramebuffer(GL_FRAMEBUFFER, fb);
}

/* A frame as a binary PPM, top row first. */
static void save(const char *name, int w, int h) {
    uint8_t *px = malloc((size_t)w * h * 4);
    read_frame(px, w, h);
    write_ppm(name, px, w, h);
    free(px);
}

extern unsigned z_gl_draws, z_gl_clears, z_gl_programs, z_gl_binds, z_gl_attribs;    /* gles.c */
extern uint32_t z_gl_clear_color;
extern int z_gl_trace;
void z_hits_dump(const char *label, int top);   /* hits.c */

/* touch.c (in services.exe) asks for a frame before each line of the tap script (and once
 * after the last): gemstone's next swap saves it as gemstone-sS-stepNN.ppm. Shared memory,
 * since each exe is a process of its own. */
unsigned *z_snap_step;
static unsigned snapped;

__attribute__((constructor)) static void init_snap(void) {
    z_snap_step = z_shalloc(sizeof *z_snap_step);
}

uint32_t z_last_swap;                        /* GetTickCount of the last swap, for gwes.c */

/* For a step whose screen doesn't change (gwes.c calls this at each wait): when 150 ms
 * pass with no swap after the step began, the step frame is the last frame shown. */
void z_snap_poll(void) {
    static unsigned seen;
    static uint32_t since;
    unsigned step = __atomic_load_n(z_snap_step, __ATOMIC_RELAXED);
    if (!last_px || step == snapped)
        return;
    if (step != seen)
        seen = step, since = shim_GetTickCount();
    if (shim_GetTickCount() - since < 150)
        return;
    char name[64];
    snapped = step;
    snprintf(name, sizeof name, "gemstone-s%u-step%02u.ppm", last_s, step);
    uint8_t *px = malloc((size_t)last_w * last_h * 4);
    memcpy(px, last_px, (size_t)last_w * last_h * 4);
    layered(px, last_w, last_h);
    write_ppm(name, px, last_w, last_h);
    free(px);
    fprintf(stderr, "zrt: egl: before script line %u: no frame since frame %u, saved as %s\n", step, last_n, name);
}

/* The screen file: a header of four words (magic "ZSCR", width, height, a count the app
 * watches, bumped after each frame) and the frame, RGBA top row first, opaque. */
#define SCREEN_MAGIC 0x5243535au
static uint32_t *screen;

static int screen_map(int w, int h) {
    static int tried;
    if (!tried) {
        tried = 1;
        const char *path = getenv("ZSCREEN");
        size_t n = 16 + (size_t)w * h * 4;
        int fd = path ? open(path, O_RDWR | O_CREAT, 0600) : -1;
        if (fd >= 0 && !ftruncate(fd, (off_t)n)) {
            void *m = mmap(NULL, n, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
            if (m != MAP_FAILED) {
                screen = m;
                screen[0] = SCREEN_MAGIC, screen[1] = (uint32_t)w, screen[2] = (uint32_t)h;
                fprintf(stderr, "zrt: egl: the screen goes to %s (%dx%d)\n", path, w, h);
            }
        }
        if (fd >= 0)
            close(fd);
    }
    return screen && screen[1] == (uint32_t)w && screen[2] == (uint32_t)h;
}

/* the layer's frame over its picture to the screen file (layer is locked) */
static void screen_put(void) {
    if (layer->ui_ok && screen_map(LAYER_W, LAYER_H)) {
        compose(screen + 4);
        __atomic_add_fetch(&screen[3], 1, __ATOMIC_RELEASE);
    }
}

/* a gemstone frame (RGBA, bottom row first) into the layer and the screen file */
static void screen_show(const uint8_t *px, int w, int h) {
    if (w != LAYER_W || h != LAYER_H) {
        if (screen_map(w, h)) {
            uint32_t *to = screen + 4;
            for (int y = 0; y < h; y++)
                for (int x = 0; x < w; x++)
                    *to++ = ((const uint32_t *)px)[(size_t)(h - 1 - y) * w + x] | 0xff000000u;
            __atomic_add_fetch(&screen[3], 1, __ATOMIC_RELEASE);
        }
        return;
    }
    pthread_mutex_lock(&layer->lock);
    for (int y = 0; y < h; y++)
        memcpy(UI + (size_t)y * w, px + 4 * (size_t)(h - 1 - y) * w, 4 * (size_t)w);
    layer->ui_ok = 1;
    screen_put();
    pthread_mutex_unlock(&layer->lock);
}

/* the HUD's frame about to be shown into the layer and the screen file */
static void hud_show(int w, int h) {
    uint8_t *px = malloc((size_t)w * h * 4);
    read_frame(px, w, h);
    pthread_mutex_lock(&layer->lock);
    for (int y = 0; y < h; y++)
        memcpy(HUD + (size_t)y * w, px + 4 * (size_t)(h - 1 - y) * w, 4 * (size_t)w);
    layer->hud_ok = 1;
    screen_put();
    pthread_mutex_unlock(&layer->lock);
    free(px);
}

/* dshow.c's side: z_video_begin locks the layer and gives the picture to fill (LAYER_W by
 * LAYER_H, RGBA top row first); z_video_end shows it (on) or takes the video away. */
uint32_t *z_video_begin(void) {
    pthread_mutex_lock(&layer->lock);
    return VIDEO;
}

void z_video_end(int on) {
    layer->on = on;
    screen_put();
    pthread_mutex_unlock(&layer->lock);
}

/* px (RGBA, bottom row first, gemstone's) with the picture under it while a video is on and
 * the HUD's frame over it */
static void layered(uint8_t *px, int w, int h) {
    if (w != LAYER_W || h != LAYER_H || (!layer->on && !layer->hud_ok))
        return;
    uint32_t *top = malloc(4 * (size_t)w * h);
    pthread_mutex_lock(&layer->lock);
    for (int y = 0; y < h; y++)                 /* compose reads the frame from ui */
        memcpy(UI + (size_t)y * w, px + 4 * (size_t)(h - 1 - y) * w, 4 * (size_t)w);
    compose(top);
    pthread_mutex_unlock(&layer->lock);
    for (int y = 0; y < h; y++)
        memcpy(px + 4 * (size_t)(h - 1 - y) * w, top + (size_t)y * w, 4 * (size_t)w);
    free(top);
}

uint32_t shim_eglSwapBuffers(uint32_t dpy, uint32_t s) {
    z_last_swap = shim_GetTickCount();
    uint32_t i = s - Z_EGL_LO - 1;
    int w = 0, h = 0;
    unsigned n = 0;
    char name[64], who[16];
    pthread_mutex_lock(&elock);
    if (i < MAX_EGL && egl[i].kind == E_SURFACE)
        w = egl[i].w, h = egl[i].h, n = ++egl[i].frames;
    pthread_mutex_unlock(&elock);
    snprintf(who, sizeof who, "%s", z_proc_name(z_proc));
    if (strchr(who, '.'))
        *strchr(who, '.') = 0;               /* "gemstone", "services" */
    if (w && !(n & (n - 1))) {
        snprintf(name, sizeof name, "%s-s%u-%04u.ppm", who, i + 1, n);
        save(name, w, h);
        fprintf(stderr, "zrt: egl: %s surface %u frame %u saved as %s (since the last: %u draws, %u clears, "
                "clear color 0x%08x, %u programs, %u texture binds, %u attribute pointers)\n", who, i + 1, n, name,
                z_gl_draws, z_gl_clears, z_gl_clear_color, z_gl_programs, z_gl_binds, z_gl_attribs);
        z_gl_draws = z_gl_clears = z_gl_programs = z_gl_binds = z_gl_attribs = 0;
    }
    if (w && n == 4)
        z_hits_dump("up to frame 4", 80);
    if (w && n == 8)
        z_hits_dump("frames 5 to 8", 400);
    if (z_gl_trace) {
        z_gl_trace = 0;
        fprintf(stderr, "zrt: egl: the draws of frame %u end\n", n);
        if (w && !strcmp(who, "gemstone")) {
            snprintf(name, sizeof name, "%s-s%u-trace%04u.ppm", who, i + 1, n);
            save(name, w, h);
        }
    }
    /* ZGLTRACE=N (tools/zrun.py --trace N): gemstone's frame N's draws, and the frame */
    static unsigned trace_at;
    if (!trace_at)
        trace_at = getenv("ZGLTRACE") ? (unsigned)atoi(getenv("ZGLTRACE")) : ~0u;
    if (w && !strcmp(who, "gemstone") && n + 1 == trace_at)
        z_gl_trace = 1;
    unsigned step = __atomic_load_n(z_snap_step, __ATOMIC_RELAXED);
    if (w && step != snapped && !strcmp(who, "gemstone")) {
        snapped = step;
        snprintf(name, sizeof name, "%s-s%u-step%02u.ppm", who, i + 1, step);
        uint8_t *px = malloc((size_t)w * h * 4);
        read_frame(px, w, h);
        layered(px, w, h);
        write_ppm(name, px, w, h);
        free(px);
        fprintf(stderr, "zrt: egl: before script line %u: frame %u saved as %s\n", step, n, name);
        snprintf(name, sizeof name, "before script line %u", step);
        z_hits_dump(name, 600);
        z_gl_trace = 1;                      /* the next frame's draws */
    }
    if (w && !strcmp(who, "gemstone")) {
        if (w != last_w || h != last_h) {
            free(last_px);
            last_px = malloc((size_t)w * h * 4);
            last_w = w, last_h = h;
        }
        read_frame(last_px, w, h);
        last_n = n, last_s = i + 1;
        screen_show(last_px, w, h);
    }
    if (w == LAYER_W && h == LAYER_H && !strcmp(who, "services"))
        hud_show(w, h);
    if (w && n % 32 == 0) {
        snprintf(name, sizeof name, "%s-s%u-last.ppm", who, i + 1);
        save(name, w, h);
    }
    return eglSwapBuffers(DPY(dpy), SURF(s));
}
