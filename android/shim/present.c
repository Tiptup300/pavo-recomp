/* The frames' way to the phone's screen without the processor (1047, docs/1047-rendering.md).
 *
 * Under the host app, $ZSOCKET names the abstract socket of the app's libzscreen.so
 * (android/host/src/main/c/zscreen.c). A presenter is one shown layer: the pages (gemstone's
 * window surface), the HUD (services.exe's) or the video (dshow.c's pictures). It connects,
 * says which layer and its size, and gets the app's hardware buffers (AHardwareBuffer): it
 * draws into one while the others are on the screen or on their way there, hands each
 * finished one over with a fence (the chip's work on it isn't waited for here), and takes
 * the next one the app has given back, waiting when none has: the firmware draws at the
 * screen's pace. A buffer not back 250 ms after it went is taken back anyway (logged once),
 * so a drawing thread is never stuck.
 *
 * For the window surfaces each buffer is an EGL image, a texture and a framebuffer in the
 * drawing context, and the firmware's framebuffer 0 is the current buffer's (egl.c,
 * gles.c); the video's buffers are written by the processor (AHardwareBuffer_lock).
 *
 * Messages (SOCK_SEQPACKET, words, the first a tag): from here HELLO "ZSHL" version layer
 * width height pid, FRAME "ZSFR" k lap fence? (the fence as SCM_RIGHTS), HIDE "ZSHD"; from
 * the app BUFFERS "ZSBF" n then the n buffers (n 0: no), FREE "ZSFE" k lap fence?, LOG "ZSLG"
 * text (into zrun.log). A buffer's lap counts its hand-overs, so that a FREE for an earlier
 * one (the buffer taken back meanwhile) is told apart.
 *
 * The video's pictures can come in buffers of zrun's own instead (phase 2, z_present_own):
 * the decoder's, from an AImageReader (dshow.c), shown by the compositor as they are, so
 * nothing converts or copies them. HELLO's version is then 2, and the app answers OWN "ZSOW"
 * n (it keeps up to n of them); each buffer goes over once, NEW "ZSNB" k and then the buffer,
 * and from then on by its slot k: FRAME "ZSFR" k lap fence? and ten words more, the part of
 * the buffer that is the picture (left top right bottom), where it goes on the layer (left
 * top right bottom, in the layer's pixels), its turn (Android's buffer transform) and its
 * colours (Android's dataspace). Each FREE hands the picture back (back(), with the fence
 * the compositor's reading ends with). */
#include <EGL/egl.h>
#include <EGL/eglext.h>
#include <GLES2/gl2.h>
#include <GLES2/gl2ext.h>
#include <android/hardware_buffer.h>
#include <dlfcn.h>
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
#include "shim.h"

#define TAG(a, b, c, d) ((uint32_t)(a) | (uint32_t)(b) << 8 | (uint32_t)(c) << 16 | (uint32_t)(d) << 24)
#define M_HELLO   TAG('Z', 'S', 'H', 'L')
#define M_BUFFERS TAG('Z', 'S', 'B', 'F')
#define M_FRAME   TAG('Z', 'S', 'F', 'R')
#define M_FREE    TAG('Z', 'S', 'F', 'E')
#define M_HIDE    TAG('Z', 'S', 'H', 'D')
#define M_LOG     TAG('Z', 'S', 'L', 'G')
#define M_OWN     TAG('Z', 'S', 'O', 'W')
#define M_NEW     TAG('Z', 'S', 'N', 'B')

#define NBUF 4                               /* the most the app may give */
#define NOWN 32                              /* the most of ours it may keep */
#define VALVE_MS 250
#define WORDS 72                             /* the longest message (a LOG line) */

static const char *const LAYER_NAME[] = {"pages", "hud", "video"};

struct present {
    int fd, layer, w, h, n, stride;          /* stride: the buffers' rows, in pixels */
    struct pbuf {
        AHardwareBuffer *hb;
        EGLImageKHR img;
        GLuint tex, fb;
        int out, fence;                      /* out: the app's; fence: its release, when ours */
        unsigned lap;
        uint64_t since;                      /* when it went */
    } b[NBUF];
    int cur;                                 /* the buffer drawn into, -1 */
    GLuint rb;                               /* the depth and stencil, when the config has them */
    EGLDisplay dpy;
    EGLContext ctx;                          /* where the images and framebuffers are */
    unsigned frames, waits, valves;          /* since the last minute line */
    uint64_t minute;
    /* the buffers are ours (z_present_own): the slots the app knows them by */
    int no;
    struct oslot {
        uint64_t id;                         /* the buffer's (0: none yet) */
        void *tag;                           /* what it came with, for back() */
        int out;
        unsigned lap;
        uint64_t since, used;
    } *o;
    uint64_t clock;                          /* counts hand-overs: the slot used longest ago goes first */
    void (*back)(void *tag, int fence);
};

static uint64_t now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000;
}

/* ---- messages ---- */

static int say(int fd, const uint32_t *w, int n, int fence) {
    struct iovec io = {(void *)w, (size_t)n * 4};
    union { struct cmsghdr h; char b[CMSG_SPACE(sizeof(int))]; } c;
    struct msghdr m = {.msg_iov = &io, .msg_iovlen = 1};
    if (fence >= 0) {
        memset(&c, 0, sizeof c);
        m.msg_control = c.b, m.msg_controllen = sizeof c.b;
        struct cmsghdr *h = CMSG_FIRSTHDR(&m);
        h->cmsg_level = SOL_SOCKET, h->cmsg_type = SCM_RIGHTS, h->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(h), &fence, sizeof(int));
    }
    ssize_t r;
    do
        r = sendmsg(fd, &m, MSG_NOSIGNAL);
    while (r < 0 && errno == EINTR);
    return r == (ssize_t)io.iov_len;
}

/* One message into w (n words at most), its descriptor in *fence (-1: none): its length in
 * bytes, 0 when none waits (MSG_DONTWAIT) or the wait timed out, -1 when the app is gone. */
static int hear(int fd, uint32_t *w, int n, int *fence, int flags) {
    struct iovec io = {w, (size_t)n * 4};
    union { struct cmsghdr h; char b[CMSG_SPACE(4 * sizeof(int))]; } c;
    struct msghdr m = {.msg_iov = &io, .msg_iovlen = 1, .msg_control = c.b, .msg_controllen = sizeof c.b};
    *fence = -1;
    ssize_t r;
    do
        r = recvmsg(fd, &m, flags | MSG_CMSG_CLOEXEC);
    while (r < 0 && errno == EINTR);
    if (r < 0)
        return errno == EAGAIN || errno == EWOULDBLOCK ? 0 : -1;
    for (struct cmsghdr *h = CMSG_FIRSTHDR(&m); h; h = CMSG_NXTHDR(&m, h))
        if (h->cmsg_level == SOL_SOCKET && h->cmsg_type == SCM_RIGHTS)
            for (size_t i = 0; i < (h->cmsg_len - CMSG_LEN(0)) / sizeof(int); i++) {
                int f;
                memcpy(&f, CMSG_DATA(h) + i * sizeof(int), sizeof f);
                if (*fence < 0)
                    *fence = f;
                else
                    close(f);
            }
    return r ? (int)r : -1;                  /* an empty message: the app closed */
}

/* The app's messages that wait, without waiting: 0, or -1 when the app is gone. */
static int drain(struct present *p) {
    for (;;) {
        uint32_t m[WORDS];
        int fence, r = hear(p->fd, m, WORDS, &fence, MSG_DONTWAIT);
        if (r <= 0) {
            if (r < 0)
                fprintf(stderr, "zrt: screen: %s: the app's end closed\n", LAYER_NAME[p->layer]);
            return r;
        }
        if (r >= 12 && m[0] == M_FREE && m[1] < (uint32_t)p->n && p->b[m[1]].out && p->b[m[1]].lap == m[2]) {
            struct pbuf *b = &p->b[m[1]];
            b->out = 0;
            if (b->fence >= 0)
                close(b->fence);
            b->fence = fence;
            continue;
        }
        if (r >= 12 && m[0] == M_FREE && m[1] < (uint32_t)p->no && p->o[m[1]].out && p->o[m[1]].lap == m[2]) {
            struct oslot *o = &p->o[m[1]];
            o->out = 0;
            p->back(o->tag, fence);          /* it has the fence now */
            o->tag = 0;
            continue;
        }
        if (fence >= 0)
            close(fence);                    /* a FREE for an earlier lap: that buffer came back already */
        if (r > 4 && m[0] == M_LOG) {
            ((char *)m)[r < WORDS * 4 ? r : WORDS * 4 - 1] = 0;
            fprintf(stderr, "zrt: screen: %s\n", (const char *)(m + 1));
        }
    }
}

static void minute(struct present *p) {
    uint64_t t = now_ms();
    if (!p->minute)
        p->minute = t;
    if (t - p->minute < 60000)
        return;
    fprintf(stderr, "zrt: screen: %s: in the last minute %u frames, %u waits for a buffer, %u taken back\n",
            LAYER_NAME[p->layer], p->frames, p->waits, p->valves);
    p->minute = t, p->frames = p->waits = p->valves = 0;
}

/* Buffer k to the app with the fence its contents wait for (taken). */
static int give(struct present *p, int k, int fence) {
    struct pbuf *b = &p->b[k];
    uint32_t m[4] = {M_FRAME, (uint32_t)k, ++b->lap, fence >= 0};
    int ok = say(p->fd, m, 4, fence);
    if (fence >= 0)
        close(fence);                        /* the message has its own */
    if (!ok) {
        fprintf(stderr, "zrt: screen: %s: the app's end is gone\n", LAYER_NAME[p->layer]);
        return 0;
    }
    b->out = 1, b->since = now_ms();
    p->frames++;
    minute(p);
    return 1;
}

/* A buffer of ours to draw into next (its release fence still in it), waiting for the app
 * when none is: an index, or -1 when the app is gone. The 250 ms count from the start of
 * the wait: a frame on the screen for a while (nothing drawn since) is no sign of trouble,
 * and the app gives it back once the next one has replaced it. */
static int take(struct present *p) {
    int waited = 0;
    uint64_t from = now_ms();
    for (;;) {
        if (drain(p) < 0)
            return -1;
        int old = -1;
        for (int i = 0; i < p->n; i++) {
            if (!p->b[i].out && i != p->cur)
                return i;
            if (p->b[i].out && (old < 0 || p->b[i].since < p->b[old].since))
                old = i;
        }
        if (old < 0)
            return -1;
        int64_t left = VALVE_MS - (int64_t)(now_ms() - from);
        if (left <= 0) {
            if (!p->valves++)
                fprintf(stderr, "zrt: screen: %s: no buffer back from the app in %d ms, so buffer %d is taken back "
                        "(logged once a minute)\n", LAYER_NAME[p->layer], VALVE_MS, old);
            p->b[old].out = 0;
            return old;
        }
        if (!waited++)
            p->waits++;
        struct pollfd q = {p->fd, POLLIN, 0};
        if (poll(&q, 1, (int)left) < 0 && errno != EINTR)
            return -1;
    }
}

/* ---- the app's buffers ---- */

struct present *z_present_open(int layer, int w, int h) {
    const char *name = getenv("ZSOCKET");
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    if (!name || !*name || strlen(name) + 1 >= sizeof a.sun_path)
        return 0;
    memcpy(a.sun_path + 1, name, strlen(name));   /* abstract: a zero byte, then the name */
    socklen_t len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + strlen(name));
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    struct present *p = calloc(1, sizeof *p);
    uint32_t m[WORDS];
    int fence = -1, got = 0;
    const char *why = "no app at the socket";
    if (fd < 0 || connect(fd, (struct sockaddr *)&a, len))
        goto fail;
    struct timeval tv = {2, 0};              /* the app answers at once, or not at all */
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    uint32_t hello[6] = {M_HELLO, 1, (uint32_t)layer, (uint32_t)w, (uint32_t)h, (uint32_t)getpid()};
    why = "no answer from the app";
    if (!say(fd, hello, 6, -1) || hear(fd, m, WORDS, &fence, 0) < 8 || m[0] != M_BUFFERS)
        goto fail;
    why = "the app said no";
    if (m[1] < 2 || m[1] > NBUF)
        goto fail;
    p->fd = fd, p->layer = layer, p->w = w, p->h = h, p->n = (int)m[1], p->cur = -1;
    why = "a buffer didn't come";
    for (got = 0; got < p->n; got++) {
        p->b[got].fence = -1;
        if (AHardwareBuffer_recvHandleFromUnixSocket(fd, &p->b[got].hb) || !p->b[got].hb)
            goto fail;
    }
    AHardwareBuffer_Desc d;
    AHardwareBuffer_describe(p->b[0].hb, &d);
    why = "the buffers aren't the window's size";
    if (d.width != (uint32_t)w || d.height != (uint32_t)h || d.format != AHARDWAREBUFFER_FORMAT_R8G8B8A8_UNORM)
        goto fail;
    p->stride = (int)d.stride;
    tv.tv_sec = 0;                           /* from here poll() does the waiting */
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    if (fence >= 0)
        close(fence);
    fprintf(stderr, "zrt: screen: %s: %d buffers %dx%d (rows of %d) from the app\n", LAYER_NAME[layer], p->n, w, h,
            p->stride);
    return p;
fail:
    fprintf(stderr, "zrt: screen: %s: %s (errno %d), so its frames go the old way\n", LAYER_NAME[layer], why, errno);
    for (int i = 0; i < got; i++)
        AHardwareBuffer_release(p->b[i].hb);
    if (fence >= 0)
        close(fence);
    if (fd >= 0)
        close(fd);
    free(p);
    return 0;
}

static PFNEGLGETNATIVECLIENTBUFFERANDROIDPROC client_buffer;
static PFNEGLCREATEIMAGEKHRPROC create_image;
static PFNEGLDESTROYIMAGEKHRPROC destroy_image;
static PFNGLEGLIMAGETARGETTEXTURE2DOESPROC image_texture;
static PFNEGLCREATESYNCKHRPROC create_sync;
static PFNEGLDESTROYSYNCKHRPROC destroy_sync;
static PFNEGLDUPNATIVEFENCEFDANDROIDPROC dup_fence;
static PFNEGLWAITSYNCKHRPROC wait_sync;

/* zd3d checks glGetError and eglGetError: the presenter's own calls leave neither set. */
static void quiet(void) {
    for (int i = 0; i < 16 && glGetError() != GL_NO_ERROR; i++) {}
    eglGetError();
}

static void wait_release(struct present *p, struct pbuf *b) {
    int fd = b->fence;
    b->fence = -1;
    if (fd < 0)
        return;
    if (create_sync && wait_sync && destroy_sync) {   /* the chip waits, not this thread */
        const EGLint a[] = {EGL_SYNC_NATIVE_FENCE_FD_ANDROID, fd, EGL_NONE};
        EGLSyncKHR s = create_sync(p->dpy, EGL_SYNC_NATIVE_FENCE_ANDROID, a);
        if (s != EGL_NO_SYNC_KHR) {          /* it has fd now */
            wait_sync(p->dpy, s, 0);
            destroy_sync(p->dpy, s);
            return;
        }
    }
    struct pollfd q = {fd, POLLIN, 0};
    poll(&q, 1, VALVE_MS);
    close(fd);
}

/* A fence for the frame drawn so far: -1 (after glFinish) without native fences. */
static int frame_fence(struct present *p) {
    if (create_sync && dup_fence && destroy_sync) {
        const EGLint a[] = {EGL_SYNC_NATIVE_FENCE_FD_ANDROID, EGL_NO_NATIVE_FENCE_FD_ANDROID, EGL_NONE};
        EGLSyncKHR s = create_sync(p->dpy, EGL_SYNC_NATIVE_FENCE_ANDROID, a);
        if (s != EGL_NO_SYNC_KHR) {
            glFlush();                       /* the fence exists once the commands went */
            int fd = dup_fence(p->dpy, s);
            destroy_sync(p->dpy, s);
            if (fd >= 0)
                return fd;
        }
    }
    glFinish();
    return -1;
}

int z_present_bind(struct present *p, void *dpy, void *cfg) {
    EGLContext ctx = eglGetCurrentContext();
    if (p->ctx)
        return p->ctx == ctx;                /* a second context: never seen, the old way */
    p->dpy = dpy, p->ctx = ctx;
    const char *egl = eglQueryString(dpy, EGL_EXTENSIONS), *gl = (const char *)glGetString(GL_EXTENSIONS);
    client_buffer = (PFNEGLGETNATIVECLIENTBUFFERANDROIDPROC)eglGetProcAddress("eglGetNativeClientBufferANDROID");
    create_image = (PFNEGLCREATEIMAGEKHRPROC)eglGetProcAddress("eglCreateImageKHR");
    destroy_image = (PFNEGLDESTROYIMAGEKHRPROC)eglGetProcAddress("eglDestroyImageKHR");
    image_texture = (PFNGLEGLIMAGETARGETTEXTURE2DOESPROC)eglGetProcAddress("glEGLImageTargetTexture2DOES");
    if (egl && strstr(egl, "EGL_ANDROID_native_fence_sync")) {
        create_sync = (PFNEGLCREATESYNCKHRPROC)eglGetProcAddress("eglCreateSyncKHR");
        destroy_sync = (PFNEGLDESTROYSYNCKHRPROC)eglGetProcAddress("eglDestroySyncKHR");
        dup_fence = (PFNEGLDUPNATIVEFENCEFDANDROIDPROC)eglGetProcAddress("eglDupNativeFenceFDANDROID");
        if (strstr(egl, "EGL_KHR_wait_sync"))
            wait_sync = (PFNEGLWAITSYNCKHRPROC)eglGetProcAddress("eglWaitSyncKHR");
    }
    if (!client_buffer || !create_image || !destroy_image || !image_texture || !gl || !strstr(gl, "GL_OES_EGL_image")) {
        fprintf(stderr, "zrt: screen: %s: no EGL images of Android's buffers here\n", LAYER_NAME[p->layer]);
        quiet();
        return 0;
    }
    GLint tex = 0, rb = 0;
    glGetIntegerv(GL_TEXTURE_BINDING_2D, &tex);
    glGetIntegerv(GL_RENDERBUFFER_BINDING, &rb);
    EGLint depth = 0, stencil = 0;
    eglGetConfigAttrib(dpy, cfg, EGL_DEPTH_SIZE, &depth);
    eglGetConfigAttrib(dpy, cfg, EGL_STENCIL_SIZE, &stencil);
    if (depth || stencil) {                  /* as the window surface would have had */
        glGenRenderbuffers(1, &p->rb);
        glBindRenderbuffer(GL_RENDERBUFFER, p->rb);
        glRenderbufferStorage(GL_RENDERBUFFER, depth && stencil ? GL_DEPTH24_STENCIL8_OES : depth ? GL_DEPTH_COMPONENT16
                              : GL_STENCIL_INDEX8, p->w, p->h);
        glBindRenderbuffer(GL_RENDERBUFFER, (GLuint)rb);
    }
    int ok = 1;
    for (int i = 0; i < p->n && ok; i++) {
        struct pbuf *b = &p->b[i];
        const EGLint a[] = {EGL_IMAGE_PRESERVED_KHR, EGL_TRUE, EGL_NONE};
        EGLClientBuffer c = client_buffer(b->hb);
        b->img = c ? create_image(dpy, EGL_NO_CONTEXT, EGL_NATIVE_BUFFER_ANDROID, c, a) : EGL_NO_IMAGE_KHR;
        if (b->img == EGL_NO_IMAGE_KHR) {
            fprintf(stderr, "zrt: screen: %s: buffer %d: no EGL image (0x%x)\n", LAYER_NAME[p->layer], i, eglGetError());
            ok = 0;
            break;
        }
        glGenTextures(1, &b->tex);
        glBindTexture(GL_TEXTURE_2D, b->tex);
        image_texture(GL_TEXTURE_2D, (GLeglImageOES)b->img);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
        glGenFramebuffers(1, &b->fb);
        glBindFramebuffer(GL_FRAMEBUFFER, b->fb);
        glFramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, b->tex, 0);
        if (depth)
            glFramebufferRenderbuffer(GL_FRAMEBUFFER, GL_DEPTH_ATTACHMENT, GL_RENDERBUFFER, p->rb);
        if (stencil)
            glFramebufferRenderbuffer(GL_FRAMEBUFFER, GL_STENCIL_ATTACHMENT, GL_RENDERBUFFER, p->rb);
        GLenum st = glCheckFramebufferStatus(GL_FRAMEBUFFER);
        if (st != GL_FRAMEBUFFER_COMPLETE) {
            fprintf(stderr, "zrt: screen: %s: buffer %d: the framebuffer isn't complete (0x%x)\n", LAYER_NAME[p->layer],
                    i, st);
            ok = 0;
        }
    }
    glBindTexture(GL_TEXTURE_2D, (GLuint)tex);
    if (ok && (p->cur = take(p)) < 0)
        ok = 0;
    if (ok) {
        wait_release(p, &p->b[p->cur]);
        /* A context's first surface sets its viewport and scissor box to its size: the
         * window's, not the 1 by 1 pbuffer's that stands in for it. */
        glViewport(0, 0, p->w, p->h);
        glScissor(0, 0, p->w, p->h);
        fprintf(stderr, "zrt: screen: %s: drawn into them (depth %d, stencil %d, fences %s)\n", LAYER_NAME[p->layer],
                depth, stencil, wait_sync ? "both ways" : dup_fence ? "to the app" : "none: glFinish");
    }
    quiet();
    return ok;
}

unsigned z_present_fb(const struct present *p) { return p && p->cur >= 0 ? p->b[p->cur].fb : 0; }

int z_present_swap(struct present *p) {
    if (!give(p, p->cur, frame_fence(p))) {
        quiet();
        return 0;
    }
    int k = take(p);
    if (k >= 0) {
        p->cur = k;
        wait_release(p, &p->b[k]);
    }
    quiet();
    return k >= 0;
}

int z_present_hide(struct present *p) {
    uint32_t m[1] = {M_HIDE};
    return say(p->fd, m, 1, -1) && drain(p) == 0;
}

uint32_t *z_present_lock(struct present *p, int *stride) {
    int k = take(p);
    if (k < 0)
        return 0;
    struct pbuf *b = &p->b[k];
    void *px = 0;
    int fence = b->fence;                    /* the lock waits for it, and closes it */
    b->fence = -1;
    int r = AHardwareBuffer_lock(b->hb, AHARDWAREBUFFER_USAGE_CPU_WRITE_OFTEN, fence, 0, &px);
    if (r || !px) {
        fprintf(stderr, "zrt: screen: %s: buffer %d can't be written (%d)\n", LAYER_NAME[p->layer], k, r);
        return 0;
    }
    p->cur = k;
    *stride = p->stride;
    return px;
}

int z_present_unlock(struct present *p) {
    int fence = -1;
    AHardwareBuffer_unlock(p->b[p->cur].hb, &fence);
    int ok = give(p, p->cur, fence);
    p->cur = -1;
    return ok;
}

/* ---- the video's own buffers (phase 2) ---- */

struct present *z_present_own(int layer, int w, int h, void (*back)(void *tag, int fence)) {
    const char *name = getenv("ZSOCKET");
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    if (!name || !*name || strlen(name) + 1 >= sizeof a.sun_path)
        return 0;
    memcpy(a.sun_path + 1, name, strlen(name));
    socklen_t len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + strlen(name));
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    struct present *p = calloc(1, sizeof *p);
    uint32_t m[WORDS];
    int fence = -1;
    const char *why = "no app at the socket";
    if (fd < 0 || !p || connect(fd, (struct sockaddr *)&a, len))
        goto fail;
    struct timeval tv = {2, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    uint32_t hello[6] = {M_HELLO, 2, (uint32_t)layer, (uint32_t)w, (uint32_t)h, (uint32_t)getpid()};
    why = "no answer from the app";
    if (!say(fd, hello, 6, -1) || hear(fd, m, WORDS, &fence, 0) < 8)
        goto fail;
    why = "the app said no";
    if (m[0] != M_OWN || m[1] < 4)
        goto fail;
    p->no = m[1] < NOWN ? (int)m[1] : NOWN;
    if (!(p->o = calloc((size_t)p->no, sizeof *p->o)))
        goto fail;
    p->fd = fd, p->layer = layer, p->w = w, p->h = h, p->cur = -1, p->back = back;
    tv.tv_sec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    if (fence >= 0)
        close(fence);
    fprintf(stderr, "zrt: screen: %s: the decoder's own buffers to the app (%d at most)\n", LAYER_NAME[layer], p->no);
    return p;
fail:
    fprintf(stderr, "zrt: screen: %s: %s (errno %d), so the pictures go the old way\n", LAYER_NAME[layer], why, errno);
    if (fence >= 0)
        close(fence);
    if (fd >= 0)
        close(fd);
    if (p)
        free(p->o);
    free(p);
    return 0;
}

/* A buffer's lasting name: Android's id (API 31, so looked up: zrun is built for 29), else
 * its address, which stays while the image reader keeps the buffer in its slot. */
static uint64_t buffer_id(AHardwareBuffer *hb) {
    static int (*get_id)(const AHardwareBuffer *, uint64_t *);
    static int looked;
    if (!looked++)
        get_id = (int (*)(const AHardwareBuffer *, uint64_t *))dlsym(RTLD_DEFAULT, "AHardwareBuffer_getId");
    uint64_t id = 0;
    if (!get_id || get_id(hb, &id) || !id)
        id = (uint64_t)(uintptr_t)hb;
    return id;
}

int z_present_put(struct present *p, AHardwareBuffer *hb, int fence, const int32_t *geom, void *tag) {
    uint64_t id = buffer_id(hb);
    int k = -1, spare = -1;
    for (int i = 0; i < p->no && k < 0; i++)
        if (p->o[i].id == id)
            k = i;
        else if (!p->o[i].out && (spare < 0 || p->o[i].used < p->o[spare].used))
            spare = i;
    if (k < 0) {                             /* a buffer the app hasn't had: over it goes, once */
        uint32_t m[2] = {M_NEW, (uint32_t)spare};
        if (spare < 0 || !say(p->fd, m, 2, -1) || AHardwareBuffer_sendHandleToUnixSocket(hb, p->fd)) {
            fprintf(stderr, "zrt: screen: %s: a buffer of ours didn't go to the app (slot %d, errno %d)\n",
                    LAYER_NAME[p->layer], spare, errno);
            if (fence >= 0)
                close(fence);
            return 0;
        }
        k = spare, p->o[k].id = id;
    }
    struct oslot *o = &p->o[k];
    uint32_t m[14] = {M_FRAME, (uint32_t)k, ++o->lap, fence >= 0};
    memcpy(m + 4, geom, 10 * sizeof m[0]);
    int ok = say(p->fd, m, 14, fence);
    if (fence >= 0)
        close(fence);
    if (!ok) {
        fprintf(stderr, "zrt: screen: %s: the app's end is gone\n", LAYER_NAME[p->layer]);
        return 0;
    }
    o->out = 1, o->tag = tag, o->since = now_ms(), o->used = ++p->clock;
    p->frames++;
    minute(p);
    return 1;
}

int z_present_poll(struct present *p, int ms) {
    if (ms > 0) {
        struct pollfd q = {p->fd, POLLIN, 0};
        if (poll(&q, 1, ms) == 0)
            p->waits++;
    }
    return drain(p) == 0;
}

void z_present_reclaim(struct present *p) {
    int old = -1;
    for (int i = 0; i < p->no; i++)
        if (p->o[i].out && (old < 0 || p->o[i].since < p->o[old].since))
            old = i;
    if (old < 0)
        return;
    if (!p->valves++)
        fprintf(stderr, "zrt: screen: %s: no picture back from the app in %d ms, so slot %d is taken back "
                "(logged once a minute)\n", LAYER_NAME[p->layer], VALVE_MS, old);
    p->o[old].out = 0;
    p->back(p->o[old].tag, -1);
    p->o[old].tag = 0;
}

void z_present_close(struct present *p) {
    if (!p)
        return;
    for (int i = 0; i < p->no; i++)          /* ours at the app: back without its word */
        if (p->o[i].out)
            p->o[i].out = 0, p->back(p->o[i].tag, -1);
    free(p->o);
    int gl = p->ctx && eglGetCurrentContext() == p->ctx;
    for (int i = 0; i < p->n; i++) {
        struct pbuf *b = &p->b[i];
        if (gl && b->fb)
            glDeleteFramebuffers(1, &b->fb);
        if (gl && b->tex)
            glDeleteTextures(1, &b->tex);
        if (b->img && destroy_image)
            destroy_image(p->dpy, b->img);
        if (b->fence >= 0)
            close(b->fence);
        AHardwareBuffer_release(b->hb);
    }
    if (gl && p->rb)
        glDeleteRenderbuffers(1, &p->rb);
    if (gl)
        quiet();
    close(p->fd);
    free(p);
}
