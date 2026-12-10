/* EGL over Android's (PLAN.md step 6). zd3d is the only caller: per device a display, a
 * config, a window surface and a context (FUN_4193b6a0), made current on the thread that
 * draws.
 *
 * EGL's objects are host pointers, so each one the firmware sees is a made-up handle from
 * Z_EGL_LO up, an index into a table. There's no window on the screen: a window surface is
 * a pbuffer of the window's client size (at the drawing scale), and eglSwapBuffers reads
 * the frame back. Under tools/zrun.py some of them are written as PPM pictures into the
 * working folder, per process P (gemstone, services) and window surface S: P-sS-NNNN.ppm
 * for frames 1, 2, 4, 8, ... and P-sS-last.ppm every 32 frames, which tools/zrun.py fetches
 * (frames_on).
 *
 * Under the host app (android/host, Firmware.kt) ZSCREEN names a file the app maps too:
 * each gemstone frame goes there (screen_show), and the app draws it in its window. And
 * with ZSOCKET, the app's own buffers (present.c, 1047) take the place of the read-back:
 * the window surfaces of gemstone (the pages) and services.exe (the HUD) are then a 1 by 1
 * pbuffer for eglMakeCurrent, the frames go into the app's buffers on the graphics chip
 * (gles.c binds the current one for the firmware's framebuffer 0), and Android's
 * compositor stacks them; the file gets a frame only when the app asks for one (the
 * report's picture). If any presenter fails, all go the old way (to_old).
 *
 * A video plays under gemstone's frame, as on an overlay plane: gemstone clears to
 * transparent black (clear color 0) and draws its controls over the picture. The video
 * layer is screen-sized and in shared memory, since the player (dshow.c) is services.exe's
 * and the frame gemstone.exe's: gemstone's frame is kept there too, and whichever side has
 * something new (a swap, a video frame) blends the frame over the picture into the screen
 * file and the step frames. With the app's buffers the picture goes to its own (the video
 * presenter) instead. */
#include <EGL/egl.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>
#include <GLES2/gl2.h>
#include <pthread.h>
#include <stdio.h>
#include <time.h>
#include <stdlib.h>
#include <string.h>
#include "shim.h"

#define MAX_EGL 64

enum { E_DISPLAY = 1, E_CONFIG, E_SURFACE, E_CONTEXT };

/* A window surface also keeps its display and config (to_old makes it again) and its
 * presenter. */
static struct { int kind; void *p; int w, h; unsigned frames; void *dpy, *cfg; struct present *pr; } egl[MAX_EGL];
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
    if (free >= 0) {
        memset(&egl[free], 0, sizeof egl[free]);
        egl[free].kind = kind, egl[free].p = p, egl[free].w = w, egl[free].h = h;
    }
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

static const char *who_am_i(char *who, size_t n) {
    snprintf(who, n, "%s", z_proc_name(z_proc));
    if (strchr(who, '.'))
        *strchr(who, '.') = 0;               /* "gemstone", "services" */
    return who;
}

/* The drawing scale (ZSCALE, the host app's: the phone's width over the screen's, 272 or
 * wider): the firmware keeps its screen (gwes.c), while the window surfaces, the screen's viewport
 * and scissor (gles.c) and the layers are that many times bigger, so a phone shows the
 * firmware's shapes at its own resolution rather than stretched. */
float z_scale = 1;

int z_scaled(int v) { return (int)(v * z_scale + 0.5f); }

/* The layers, bottom to top: the picture (opaque), while a video is on; gemstone's last
 * frame; the HUD's last frame (zhud_serv's, in services.exe: the lock screen, the media
 * controllers), which clears to transparent black as gemstone does. RGBA, top row first,
 * LAYER_W by LAYER_H: the screen at the drawing scale. Also what both processes know of the
 * app's buffers: whether gemstone's pages go there (presented), and whether a presenter
 * failed (old: then every one goes the old way, which composes the layers here). */
static int LAYER_W = 272, LAYER_H = 480;
struct layer {
    pthread_mutex_t lock;
    int on, ui_ok, hud_ok;
    int presented, old;
    unsigned drawn[2];                       /* frames gemstone's pages and the HUD drew, for the log */
    int dark;                                /* the app is out of sight (touch.c's display off) */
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
    LAYER_W = z_scaled(z_screen_w()), LAYER_H = z_scaled(z_screen_h());
    layer = z_shalloc(sizeof *layer + 3 * LAYER_N * 4);
    z_shared_mutex(&layer->lock);
}

void z_layer_size(int *w, int *h) { *w = LAYER_W, *h = LAYER_H; }

/* This thread's window surface's presenter (made current with it), for gles.c. */
static __thread struct present *now;

unsigned z_window_fb(void) { return z_present_fb(now); }

/* Pictures of the frames (the PPMs, the step frames, a traced frame's) are for the PC's
 * tools: under tools/zrun.py (no ZSCREEN), or when the firmware's root holds a file named
 * frames (tools/apptest.py puts one there). On the phone they were 7 MB written every 32
 * frames that nobody read. */
static int frames_on(void) {
    static int on = -1;
    if (on < 0) {
        char path[Z_PATH_MAX];
        const char *fs = getenv("ZFS");
        on = !getenv("ZSCREEN") ||
             (fs && snprintf(path, sizeof path, "%s/frames", fs) < (int)sizeof path && !access(path, F_OK));
    }
    return on;
}

uint32_t shim_eglCreateWindowSurface(uint32_t dpy, uint32_t cfg, uint32_t window, uint32_t attribs) {
    int w = 0, h = 0;
    if (!z_window_size(window, &w, &h) || w <= 0 || h <= 0) {
        __atomic_store_n(&last_error, EGL_BAD_NATIVE_WINDOW, __ATOMIC_RELAXED);
        return 0;
    }
    w = z_scaled(w), h = z_scaled(h);        /* at the drawing scale; the firmware's viewport grows in gles.c */
    /* gemstone's pages and the HUD go to the app's buffers when it has some (one window each) */
    char who[16];
    int kind = !strcmp(who_am_i(who, sizeof who), "gemstone") ? Z_PAGES : !strcmp(who, "services") ? Z_HUD : -1;
    static int opened;
    struct present *pr = 0;
    if (kind >= 0 && !opened && !__atomic_load_n(&layer->old, __ATOMIC_ACQUIRE) && getenv("ZSOCKET")) {
        opened = 1;
        if (!(pr = z_present_open(kind, w, h)))
            __atomic_store_n(&layer->old, 1, __ATOMIC_RELEASE);   /* all or nothing (to_old) */
    }
    const EGLint a[] = {EGL_WIDTH, pr ? 1 : w, EGL_HEIGHT, pr ? 1 : h, EGL_NONE};
    EGLSurface s = eglCreatePbufferSurface(DPY(dpy), CFG(cfg), a);
    if (s == EGL_NO_SURFACE) {
        fprintf(stderr, "zrt: egl: eglCreatePbufferSurface(%dx%d) failed (0x%x)\n", w, h, eglGetError());
        z_present_close(pr);
        return 0;
    }
    if (pr)
        fprintf(stderr, "zrt: egl: window 0x%x: %dx%d in the app's buffers (scale %g)\n", window, w, h, z_scale);
    else
        fprintf(stderr, "zrt: egl: window 0x%x: a %dx%d pbuffer (scale %g)\n", window, w, h, z_scale);
    uint32_t r = put(E_SURFACE, s, w, h);
    uint32_t i = r - Z_EGL_LO - 1;
    EGLDisplay d = DPY(dpy);                 /* outside elock: get() takes it */
    EGLConfig c = CFG(cfg);
    pthread_mutex_lock(&elock);
    if (r)
        egl[i].dpy = d, egl[i].cfg = c, egl[i].pr = pr;
    pthread_mutex_unlock(&elock);
    return r;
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
    uint32_t i = s - Z_EGL_LO - 1;
    struct present *pr = 0;
    pthread_mutex_lock(&elock);
    if (i < MAX_EGL && egl[i].kind == E_SURFACE)
        pr = egl[i].pr, egl[i].pr = 0;
    pthread_mutex_unlock(&elock);
    if (pr == now)
        now = 0;
    z_present_close(pr);
    EGLBoolean r = eglDestroySurface(DPY(dpy), SURF(s));
    drop(s);
    return r;
}

uint32_t shim_eglDestroyContext(uint32_t dpy, uint32_t c) {
    EGLBoolean r = eglDestroyContext(DPY(dpy), CTX(c));
    drop(c);
    return r;
}

static int screen_map(int w, int h);
static void screen_mode(void);

/* Window surface i (current on this thread, in the context drawing) the old way: its
 * presenter closed, a full-size pbuffer in place of the 1 by 1 one, and every other
 * presenter the same way at its next frame (layer->old: all or nothing, since the old way
 * composes the HUD over the pages in the screen file). */
static void to_old(uint32_t i) {
    pthread_mutex_lock(&elock);
    struct present *pr = egl[i].pr;
    EGLDisplay dpy = egl[i].dpy;
    EGLConfig cfg = egl[i].cfg;
    EGLSurface small = egl[i].p;
    int w = egl[i].w, h = egl[i].h;
    egl[i].pr = 0;
    pthread_mutex_unlock(&elock);
    __atomic_store_n(&layer->old, 1, __ATOMIC_RELEASE);
    screen_map(LAYER_W, LAYER_H);            /* the app shows the file again (mode 0) */
    screen_mode();
    if (!pr)
        return;
    now = 0;
    const EGLint a[] = {EGL_WIDTH, w, EGL_HEIGHT, h, EGL_NONE};
    EGLSurface big = eglCreatePbufferSurface(dpy, cfg, a);
    EGLContext ctx = eglGetCurrentContext();
    if (big == EGL_NO_SURFACE || !eglMakeCurrent(dpy, big, big, ctx)) {
        fprintf(stderr, "zrt: egl: window surface %u can't go the old way (0x%x)\n", i + 1, eglGetError());
        z_present_close(pr);
        return;
    }
    z_present_close(pr);                     /* its framebuffers go with the context still current */
    eglDestroySurface(dpy, small);
    pthread_mutex_lock(&elock);
    egl[i].p = big;
    pthread_mutex_unlock(&elock);
    z_gl_window();
    fprintf(stderr, "zrt: egl: window surface %u: the frames go the old way now (a %dx%d pbuffer)\n", i + 1, w, h);
}

uint32_t shim_eglMakeCurrent(uint32_t dpy, uint32_t draw, uint32_t read, uint32_t ctx) {
    EGLBoolean r = eglMakeCurrent(DPY(dpy), draw ? SURF(draw) : EGL_NO_SURFACE, read ? SURF(read) : EGL_NO_SURFACE,
                                  ctx ? CTX(ctx) : EGL_NO_CONTEXT);
    if (!r) {
        fprintf(stderr, "zrt: egl: eglMakeCurrent failed (0x%x)\n", eglGetError());
        return r;
    }
    uint32_t i = draw - Z_EGL_LO - 1;
    struct present *pr = 0;
    void *cfg = 0;
    pthread_mutex_lock(&elock);
    if (draw && i < MAX_EGL && egl[i].kind == E_SURFACE)
        pr = egl[i].pr, cfg = egl[i].cfg;
    pthread_mutex_unlock(&elock);
    now = pr;
    if (pr && !z_present_bind(pr, DPY(dpy), cfg)) {
        to_old(i);
        /* the context's first surface was the 1 by 1 one: the viewport and scissor box as
         * the full one would have set them, before the firmware draws */
        glViewport(0, 0, egl[i].w, egl[i].h);
        glScissor(0, 0, egl[i].w, egl[i].h);
    } else if (pr) {
        char who[16];
        if (!strcmp(who_am_i(who, sizeof who), "gemstone"))
            __atomic_store_n(&layer->presented, 1, __ATOMIC_RELEASE);
    }
    if (ctx)
        z_gl_window();
    return r;
}

/* gemstone's last frame, kept for a step frame of a screen that stopped changing. */
static uint8_t *last_px;
static int last_w, last_h;
static unsigned last_n, last_s;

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

/* The frame about to be shown (RGBA, bottom row first), into px (w * h * 4 bytes): the
 * window's framebuffer as the firmware sees it, the current app buffer's with a presenter. */
static void read_frame(uint8_t *px, int w, int h) {
    GLint fb = 0;
    GLuint win = z_window_fb();
    glGetIntegerv(GL_FRAMEBUFFER_BINDING, &fb);
    if ((GLuint)fb != win)
        glBindFramebuffer(GL_FRAMEBUFFER, win);
    glPixelStorei(GL_PACK_ALIGNMENT, 4);
    glReadPixels(0, 0, w, h, GL_RGBA, GL_UNSIGNED_BYTE, px);
    if ((GLuint)fb != win)
        glBindFramebuffer(GL_FRAMEBUFFER, (GLuint)fb);
}

/* gemstone's frame n of window surface s, read back into last_px */
static void keep_frame(int w, int h, unsigned n, unsigned s) {
    if (w != last_w || h != last_h) {
        free(last_px);
        last_px = malloc((size_t)w * h * 4);
        last_w = w, last_h = h;
    }
    read_frame(last_px, w, h);
    last_n = n, last_s = s;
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

/* Whether a step frame is owed: gwes.c's waits wake for it every 50 ms (gemstone sleeps
 * through a video, and its steps went unsaved) */
int z_snap_owed(void) {
    return last_px && __atomic_load_n(z_snap_step, __ATOMIC_RELAXED) != snapped;
}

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

/* The screen file (Screen.kt): a header of eight words and the frame, RGBA top row first,
 * opaque. The words: magic "ZSC2", width, height; a count the app watches, bumped after
 * each frame put here; the mode: 1 when gemstone's frames go to the app's buffers instead
 * (1047), so that a frame comes here only for the first and when the app asks (want, a
 * count it bumps, not yet done, gemstone's answer: the report's picture), 0 when every
 * frame comes here; want; done; 0. */
#define SCREEN_MAGIC 0x3243535au
enum { S_MAGIC, S_W, S_H, S_COUNT, S_MODE, S_WANT, S_DONE, S_HEAD = 8 };
static uint32_t *screen;

static int screen_map(int w, int h) {
    static int tried;
    if (!tried) {
        tried = 1;
        const char *path = getenv("ZSCREEN");
        size_t n = 4 * S_HEAD + (size_t)w * h * 4;
        int fd = path ? open(path, O_RDWR | O_CREAT, 0600) : -1;
        if (fd >= 0 && !ftruncate(fd, (off_t)n)) {
            void *m = mmap(NULL, n, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
            if (m != MAP_FAILED) {
                screen = m;
                screen[S_W] = (uint32_t)w, screen[S_H] = (uint32_t)h;
                screen_mode();
                __atomic_store_n(&screen[S_MAGIC], SCREEN_MAGIC, __ATOMIC_RELEASE);
                fprintf(stderr, "zrt: egl: the screen goes to %s (%dx%d)\n", path, w, h);
            }
        }
        if (fd >= 0)
            close(fd);
    }
    return screen && screen[S_W] == (uint32_t)w && screen[S_H] == (uint32_t)h;
}

/* the mode word as both processes know it now */
static void screen_mode(void) {
    if (screen)
        __atomic_store_n(&screen[S_MODE], __atomic_load_n(&layer->presented, __ATOMIC_ACQUIRE) &&
                         !__atomic_load_n(&layer->old, __ATOMIC_ACQUIRE), __ATOMIC_RELEASE);
}

/* the layer's frame over its picture to the screen file (layer is locked) */
static void screen_put(void) {
    if (layer->ui_ok && screen_map(LAYER_W, LAYER_H)) {
        compose(screen + S_HEAD);
        __atomic_add_fetch(&screen[S_COUNT], 1, __ATOMIC_RELEASE);
    }
}

/* a gemstone frame (RGBA, bottom row first) into the layer and the screen file */
static void screen_show(const uint8_t *px, int w, int h) {
    if (w != LAYER_W || h != LAYER_H) {
        if (screen_map(w, h)) {
            uint32_t *to = screen + S_HEAD;
            for (int y = 0; y < h; y++)
                for (int x = 0; x < w; x++)
                    *to++ = ((const uint32_t *)px)[(size_t)(h - 1 - y) * w + x] | 0xff000000u;
            __atomic_add_fetch(&screen[S_COUNT], 1, __ATOMIC_RELEASE);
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

/* dshow.c's side: z_video_begin gives the picture to fill, LAYER_W by LAYER_H, RGBA top row
 * first, rows *stride pixels apart: the next of the app's video buffers (services.exe's
 * video presenter, opened at the first picture), else the video layer, locked; z_video_end
 * shows it (on) or takes the video away; z_video_off takes the video away. */
static pthread_mutex_t video_lock = PTHREAD_MUTEX_INITIALIZER;
static struct present *video;
static int video_tried, video_out;           /* video_out: the picture is one of video's buffers */

uint32_t *z_video_begin(int *stride) {
    pthread_mutex_lock(&video_lock);
    if (video && __atomic_load_n(&layer->old, __ATOMIC_ACQUIRE))
        z_present_close(video), video = 0;
    if (!video_tried && !__atomic_load_n(&layer->old, __ATOMIC_ACQUIRE) && getenv("ZSOCKET")) {
        video_tried = 1;
        if (!(video = z_present_open(Z_VIDEO, LAYER_W, LAYER_H)))
            __atomic_store_n(&layer->old, 1, __ATOMIC_RELEASE);
    }
    if (video) {
        uint32_t *px = z_present_lock(video, stride);
        if (px) {
            video_out = 1;
            return px;                       /* video_lock stays held until z_video_end */
        }
        z_present_close(video), video = 0;
        __atomic_store_n(&layer->old, 1, __ATOMIC_RELEASE);
    }
    pthread_mutex_lock(&layer->lock);
    video_out = 0;
    *stride = LAYER_W;
    return VIDEO;
}

void z_video_end(int on) {
    if (video_out) {
        video_out = 0;
        if (!z_present_unlock(video)) {
            z_present_close(video), video = 0;
            __atomic_store_n(&layer->old, 1, __ATOMIC_RELEASE);
        }
        pthread_mutex_unlock(&video_lock);
        return;
    }
    layer->on = on;
    screen_put();
    pthread_mutex_unlock(&layer->lock);
    pthread_mutex_unlock(&video_lock);
}

void z_video_off(void) {
    pthread_mutex_lock(&video_lock);
    if (video && !z_present_hide(video))
        z_present_close(video), video = 0;
    if (!video) {
        pthread_mutex_lock(&layer->lock);
        layer->on = 0;
        screen_put();
        pthread_mutex_unlock(&layer->lock);
    }
    pthread_mutex_unlock(&video_lock);
}

/* the frames drawn so far by gemstone's pages and by the HUD (touch.c's log) */
/* The app out of sight (touch.c, services.exe), for every process: the firmware was told
 * its display is off, which stops its drawing on a timer but not an animation already
 * running (Now Playing's big sliding artist name); so each frame of the pages or the HUD
 * waits DARK_MS before it goes while it lasts: two frames a second at most, unseen. */
#define DARK_MS 500
void z_screen_dark(int dark) { __atomic_store_n(&layer->dark, dark, __ATOMIC_RELEASE); }
int z_screen_off(void) { return __atomic_load_n(&layer->dark, __ATOMIC_ACQUIRE); }

void z_frames_drawn(unsigned *pages, unsigned *hud) {
    *pages = __atomic_load_n(&layer->drawn[0], __ATOMIC_RELAXED);
    *hud = __atomic_load_n(&layer->drawn[1], __ATOMIC_RELAXED);
}

/* Phase 2: whether a video's pictures may go to the app in the decoder's own buffers
 * (dshow.c): only while the app shows the layers (not the old way, which composes them
 * here). The video presenter above, if one is open, makes way: the app keeps one
 * connection per layer, and a new one would end it. */
int z_video_own_ok(void) {
    if (!getenv("ZSOCKET") || __atomic_load_n(&layer->old, __ATOMIC_ACQUIRE))
        return 0;
    pthread_mutex_lock(&video_lock);
    if (video)
        z_present_close(video), video = 0;
    video_tried = 0;
    pthread_mutex_unlock(&video_lock);
    return 1;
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
    struct present *pr = 0;
    char name[64], who[16];
    pthread_mutex_lock(&elock);
    if (i < MAX_EGL && egl[i].kind == E_SURFACE)
        w = egl[i].w, h = egl[i].h, n = ++egl[i].frames, pr = egl[i].pr;
    pthread_mutex_unlock(&elock);
    who_am_i(who, sizeof who);
    int pages = w && !strcmp(who, "gemstone"), hud = w == LAYER_W && h == LAYER_H && !strcmp(who, "services");
    if (pages || hud)
        __atomic_add_fetch(&layer->drawn[hud], 1, __ATOMIC_RELAXED);
    if (pages || hud) {
        /* a page made while the loop draws without waiting (its way in, an animation) is
         * fitted after its first frame, not when the loop next waits (1065, 1066) */
        void z_xui_fit(void);                  /* xuitree.c */
        void z_tailor_frame(void);             /* android/runtime/zload.c */
        z_xui_fit();
        z_tailor_frame();
    }
    if ((pages || hud) && z_screen_off()) {
        struct timespec t = {0, DARK_MS * 1000000L};
        nanosleep(&t, 0);
    }
    /* a presenter failed somewhere: this frame is read back from the app's buffer the old
     * way, and the surface goes the old way after it */
    int old = pr && __atomic_load_n(&layer->old, __ATOMIC_ACQUIRE);
    /* ZEVERY=FROM-TO: each of gemstone's frames in that range saved too (a transition's) */
    static int every_lo = -1, every_hi;
    if (every_lo < 0 && sscanf(getenv("ZEVERY") ? getenv("ZEVERY") : "", "%d-%d", &every_lo, &every_hi) != 2)
        every_lo = 0, every_hi = -1;
    if (pages && (int)n >= every_lo && (int)n <= every_hi && (n & (n - 1)) && frames_on()) {
        char ppm[48];
        snprintf(ppm, sizeof ppm, "%s-s%u-%04u.ppm", who, i + 1, n);
        save(ppm, w, h);
    }
    if (w && !(n & (n - 1))) {
        name[0] = 0;
        if (frames_on()) {
            char ppm[48];
            snprintf(ppm, sizeof ppm, "%s-s%u-%04u.ppm", who, i + 1, n);
            save(ppm, w, h);
            snprintf(name, sizeof name, " saved as %s", ppm);
        }
        fprintf(stderr, "zrt: egl: %s surface %u frame %u%s (since the last: %u draws, %u clears, "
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
        if (pages && frames_on()) {
            snprintf(name, sizeof name, "%s-s%u-trace%04u.ppm", who, i + 1, n);
            save(name, w, h);
        }
    }
    /* ZGLTRACE=N (tools/zrun.py --trace N): gemstone's frame N's draws, and the frame */
    static unsigned trace_at;
    if (!trace_at)
        trace_at = getenv("ZGLTRACE") ? (unsigned)atoi(getenv("ZGLTRACE")) : ~0u;
    if (pages && n + 1 == trace_at)
        z_gl_trace = 1;
    unsigned step = __atomic_load_n(z_snap_step, __ATOMIC_RELAXED);
    if (pages && step != snapped && frames_on()) {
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
    if (pages) {
        /* with the app's buffers a frame comes to the screen file only as the first one and
         * when the app asks (the report's picture) */
        static unsigned shots;
        uint32_t want = screen ? __atomic_load_n(&screen[S_WANT], __ATOMIC_ACQUIRE) : 0;
        int shot = pr && !old && (!shots || (screen && want != screen[S_DONE]));
        if (!pr || old || shot || frames_on())
            keep_frame(w, h, n, i + 1);
        if (!pr || old || shot)
            screen_show(last_px, w, h);
        if (shot) {
            shots++;
            if (screen)
                screen[S_DONE] = want, screen_mode();
        }
    }
    if (hud && (!pr || old))
        hud_show(w, h);
    if (w && n % 32 == 0 && frames_on()) {
        snprintf(name, sizeof name, "%s-s%u-last.ppm", who, i + 1);
        save(name, w, h);
    }
    if (pr && !old) {
        int ok = hud && z_gl_empty() ? z_present_hide(pr) : z_present_swap(pr);
        if (ok) {
            z_gl_window();
            return EGL_TRUE;
        }
        /* the app is gone: the frame, still in the buffer, goes the old way */
        old = 1;
        if (pages) {
            keep_frame(w, h, n, i + 1);
            screen_show(last_px, w, h);
        } else if (hud)
            hud_show(w, h);
    }
    if (old) {
        to_old(i);
        return EGL_TRUE;
    }
    return eglSwapBuffers(DPY(dpy), SURF(s));
}
