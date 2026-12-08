/* libzscreen.so (1047, docs/1047-rendering.md): the app's side of the frames that stay on
 * the graphics chip. zrun (android/shim/present.c) connects to the abstract socket the app
 * names in $ZSOCKET once per shown layer: the pages (gemstone's), the HUD (services.exe's)
 * and the video (its player's). Each gets three hardware buffers made here (the app's
 * allocator, which an app surely reaches; zrun only imports them), draws into one, hands
 * it over with a fence, and gets it back when Android's compositor lets it go.
 *
 * Here each layer is a child SurfaceControl of the SurfaceView under Screen.kt (Zscreen.kt),
 * stacked video, pages, HUD over a black backdrop, the buffer scaled into the frame's place
 * (place) and the pages and HUD mirrored top to bottom (GL's rows go bottom first). A frame
 * goes on screen in a transaction, one at a time per layer: the next waits, ready, until
 * the one before is committed (taken for the next refresh), and the completion of each
 * (once presented) gives back the frame it replaced, with its release fence; so zrun draws
 * at the screen's pace, a frame a refresh at most. Without a surface (the app in the
 * background) the newest frame of each layer is kept for the next one and the others go
 * back 100 ms after they came. A buffer is free (zrun's), ready, pending (in a transaction
 * not yet complete), shown, or held (going back); its lap, counted by zrun at each
 * hand-over, tells its turns apart.
 *
 * The video's pictures may come in zrun's own buffers instead (phase 2: the decoder's, from
 * an image reader, so nothing converts or copies them): HELLO version 2, answered OWN with
 * the slots kept here; each buffer comes once (NEW, then the buffer) into its slot, and each
 * frame says the picture's part of it, where it goes on the layer, its turn and its colours,
 * which the layer's geometry takes (own_geometry).
 *
 * Messages (SOCK_SEQPACKET, words, the first a tag; see present.c): from zrun HELLO, FRAME,
 * HIDE, NEW; from here BUFFERS (0: no), OWN, FREE, LOG (into zrun.log, as are the errors
 * here). */
#include <android/data_space.h>
#include <android/hardware_buffer.h>
#include <android/log.h>
#include <android/native_window.h>
#include <android/native_window_jni.h>
#include <android/surface_control.h>
#include <errno.h>
#include <jni.h>
#include <poll.h>
#include <pthread.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define TAG(a, b, c, d) ((uint32_t)(a) | (uint32_t)(b) << 8 | (uint32_t)(c) << 16 | (uint32_t)(d) << 24)
#define M_HELLO   TAG('Z', 'S', 'H', 'L')
#define M_BUFFERS TAG('Z', 'S', 'B', 'F')
#define M_FRAME   TAG('Z', 'S', 'F', 'R')
#define M_FREE    TAG('Z', 'S', 'F', 'E')
#define M_HIDE    TAG('Z', 'S', 'H', 'D')
#define M_LOG     TAG('Z', 'S', 'L', 'G')
#define M_OWN     TAG('Z', 'S', 'O', 'W')
#define M_NEW     TAG('Z', 'S', 'N', 'B')

enum { PAGES, HUD, VIDEO, LAYERS };
static const char *const NAME[LAYERS] = {"pages", "hud", "video"};
static const char *const SURFACE[LAYERS] = {"zune pages", "zune hud", "zune video"};
static const int Z[LAYERS] = {1, 2, 0};      /* bottom to top: video, pages, HUD */
#define NALLOC 3                             /* the buffers made here for a layer */
#define NBUF 32                              /* slots: those, or zrun's own (the video's) */
#define MAXCONN 8
#define HOLD_MS 100
#define WORDS 72

enum { B_FREE, B_READY, B_PENDING, B_SHOWN, B_HELD };

struct buf {
    AHardwareBuffer *hb;
    int state, fence;
    unsigned lap;
    int64_t came;
    ARect crop, dest;                        /* zrun's own: the picture's part, its place on the layer */
    int transform, space;                    /* its turn, its colours */
};

struct tx;
struct layer {
    int fd, w, h;                            /* zrun's connection, -1 */
    int own;                                 /* the buffers are zrun's (the video's decoder's) */
    unsigned epoch;                          /* a connection's turn: completions of an earlier one are ignored */
    struct buf b[NBUF];
    int ready[NBUF], nready;                 /* oldest first */
    int pending, shown;                      /* buffers, -1 */
    struct tx *tx;                           /* the pending one's transaction */
    int hidden, told;                        /* told: what the surface last heard, 1 shown, 0 hidden, -1 nothing */
    ASurfaceControl *sc;
};

/* A transaction's buffers, for its commit and completion: the one it put on screen (set)
 * and the one that replaces (prev); for a detach, the pending and the shown one. want and
 * got: its callbacks (1 commit, 2 completion), freed when both came. */
struct tx {
    int detach, n, want, got;
    struct { int layer, set, prev, fence; unsigned epoch, set_lap, prev_lap; ASurfaceControl *sc; } e[LAYERS];
};

/* A callback that came, for the server thread. */
struct ev { struct ev *next; struct tx *x; int what; };

static struct {
    pthread_mutex_t mu, qmu;                 /* qmu: only the callbacks' list, for Android's threads */
    int listen, wake, failed;
    int conn[MAXCONN];                       /* connections before their HELLO */
    struct layer l[LAYERS];
    ANativeWindow *win;
    ASurfaceControl *back;
    ARect at;
    int placed;
    struct ev *done;                         /* callbacks, newest first */
    int frames;                              /* page frames shown */
    float hz;                                /* the screen's top refresh rate, asked for (1049) */
} S = {.mu = PTHREAD_MUTEX_INITIALIZER, .qmu = PTHREAD_MUTEX_INITIALIZER, .listen = -1, .wake = -1};

static int64_t now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static int say(int fd, const void *m, size_t len, int fence) {
    struct iovec io = {(void *)m, len};
    union { struct cmsghdr h; char b[CMSG_SPACE(sizeof(int))]; } c;
    struct msghdr h = {.msg_iov = &io, .msg_iovlen = 1};
    if (fence >= 0) {
        memset(&c, 0, sizeof c);
        h.msg_control = c.b, h.msg_controllen = sizeof c.b;
        struct cmsghdr *ch = CMSG_FIRSTHDR(&h);
        ch->cmsg_level = SOL_SOCKET, ch->cmsg_type = SCM_RIGHTS, ch->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(ch), &fence, sizeof(int));
    }
    ssize_t r;
    do
        r = sendmsg(fd, &h, MSG_DONTWAIT | MSG_NOSIGNAL);
    while (r < 0 && errno == EINTR);
    return r == (ssize_t)len;
}

/* One waiting message (0: none, -1: the connection is gone), its descriptor in *fence. */
static int hear(int fd, uint32_t *m, int *fence) {
    struct iovec io = {m, WORDS * 4};
    union { struct cmsghdr h; char b[CMSG_SPACE(4 * sizeof(int))]; } c;
    struct msghdr h = {.msg_iov = &io, .msg_iovlen = 1, .msg_control = c.b, .msg_controllen = sizeof c.b};
    *fence = -1;
    ssize_t r;
    do
        r = recvmsg(fd, &h, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
    while (r < 0 && errno == EINTR);
    if (r < 0)
        return errno == EAGAIN || errno == EWOULDBLOCK ? 0 : -1;
    for (struct cmsghdr *ch = CMSG_FIRSTHDR(&h); ch; ch = CMSG_NXTHDR(&h, ch))
        if (ch->cmsg_level == SOL_SOCKET && ch->cmsg_type == SCM_RIGHTS)
            for (size_t i = 0; i < (ch->cmsg_len - CMSG_LEN(0)) / sizeof(int); i++) {
                int f;
                memcpy(&f, CMSG_DATA(ch) + i * sizeof(int), sizeof f);
                if (*fence < 0)
                    *fence = f;
                else
                    close(f);
            }
    return r ? (int)r : -1;
}

/* A line to logcat and, through a connection, to zrun.log (mu held). */
static void tell(const char *fmt, ...) {
    uint32_t m[WORDS];
    char *text = (char *)(m + 1);
    size_t room = (WORDS - 1) * 4, n = (size_t)snprintf(text, room, "app: ");
    va_list a;
    va_start(a, fmt);
    vsnprintf(text + n, room - n, fmt, a);
    va_end(a);
    m[0] = M_LOG;
    __android_log_print(ANDROID_LOG_INFO, "zune", "screen: %s", text);
    for (int i = 0; i < LAYERS; i++)
        if (S.l[i].fd >= 0) {
            say(S.l[i].fd, m, 4 + strlen(text) + 1, -1);
            break;
        }
}

static void unready(struct layer *l, int k) {
    for (int j = 0; j < l->nready; j++)
        if (l->ready[j] == k) {
            memmove(&l->ready[j], &l->ready[j + 1], (size_t)(l->nready - j - 1) * sizeof l->ready[0]);
            l->nready--;
            return;
        }
}

/* Buffer k back to zrun, after fence (taken), if it is still where the transaction left it. */
static void give_back(struct layer *l, int k, unsigned lap, int state, int fence) {
    struct buf *b = k >= 0 ? &l->b[k] : 0;
    if (!b || b->state != state || b->lap != lap || (state == B_SHOWN && l->shown == k)) {
        if (fence >= 0)
            close(fence);
        return;
    }
    b->state = B_FREE;
    uint32_t m[4] = {M_FREE, (uint32_t)k, lap, fence >= 0};
    say(l->fd, m, sizeof m, fence);
    if (fence >= 0)
        close(fence);
}

/* a ready frame that will never show back to zrun: zrun's own chip work on it comes first */
static void unshown(struct layer *l, int k) {
    struct buf *b = &l->b[k];
    unready(l, k);
    if (b->fence >= 0)
        close(b->fence), b->fence = -1;
    b->state = B_READY;
    give_back(l, k, b->lap, B_READY, -1);
}

/* without a surface: every ready frame but the newest is held, to go back HOLD_MS after it came */
static void hold_older(struct layer *l) {
    while (l->nready > 1) {
        int k = l->ready[0];
        unready(l, k);
        if (l->b[k].fence >= 0)
            close(l->b[k].fence), l->b[k].fence = -1;
        l->b[k].state = B_HELD;
    }
}

/* A picture of zrun's own onto the frame's place: the part that is the picture, turned and
 * scaled into where it goes (in the layer's pixels, the frame's at its size), in its colours. */
static void own_geometry(ASurfaceTransaction *t, struct layer *l, const struct buf *b) {
    if (!S.placed || l->w <= 0 || !l->sc)
        return;
    float sx = (float)(S.at.right - S.at.left) / (float)l->w, sy = (float)(S.at.bottom - S.at.top) / (float)l->h;
    ARect to = {S.at.left + (int)(b->dest.left * sx + 0.5f), S.at.top + (int)(b->dest.top * sy + 0.5f),
                S.at.left + (int)(b->dest.right * sx + 0.5f), S.at.top + (int)(b->dest.bottom * sy + 0.5f)};
    if (to.right <= to.left || to.bottom <= to.top || b->crop.right <= b->crop.left || b->crop.bottom <= b->crop.top)
        return;
    ASurfaceTransaction_setGeometry(t, l->sc, &b->crop, &to, b->transform);
    ASurfaceTransaction_setBufferDataSpace(t, l->sc, (enum ADataSpace)b->space);
}

static void geometry(ASurfaceTransaction *t, int i) {
    struct layer *l = &S.l[i];
    if (!S.placed || l->w <= 0 || !l->sc)
        return;
    if (i == VIDEO && l->own) {
        int k = l->pending >= 0 ? l->pending : l->shown;
        if (k >= 0)
            own_geometry(t, l, &l->b[k]);
        return;
    }
    if (i == VIDEO) {                        /* the processor's pictures, the frame's size */
        ARect all = {0, 0, l->w, l->h};
        ASurfaceTransaction_setGeometry(t, l->sc, &all, &S.at, 0);
        ASurfaceTransaction_setBufferDataSpace(t, l->sc, ADATASPACE_SRGB);
        return;
    }
    ASurfaceTransaction_setPosition(t, l->sc, S.at.left, S.at.top);
    ASurfaceTransaction_setScale(t, l->sc, (float)(S.at.right - S.at.left) / (float)l->w,
                                 (float)(S.at.bottom - S.at.top) / (float)l->h);
    ASurfaceTransaction_setBufferTransform(t, l->sc, ANATIVEWINDOW_TRANSFORM_MIRROR_VERTICAL);
}

static void committed(void *ctx, ASurfaceTransactionStats *stats);
static void completed(void *ctx, ASurfaceTransactionStats *stats);

/* The layer's next frame (or its showing or hiding) onto the screen, when no transaction of
 * its own is pending (mu held). */
static void push(int i) {
    struct layer *l = &S.l[i];
    int show = !l->hidden;
    if (!l->sc || l->pending >= 0 || (!l->nready && l->told == show))
        return;
    ASurfaceTransaction *t = ASurfaceTransaction_create();
    struct tx *x = l->nready ? calloc(1, sizeof *x) : 0;
    if (!t || (l->nready && !x)) {
        free(x);
        if (t)
            ASurfaceTransaction_delete(t);
        return;
    }
    if (x) {
        int k = l->ready[0];
        struct buf *b = &l->b[k];
        unready(l, k);
        x->n = 1, x->want = 3;
        x->e[0].layer = i, x->e[0].epoch = l->epoch, x->e[0].sc = l->sc, x->e[0].fence = -2;
        x->e[0].set = k, x->e[0].set_lap = b->lap;
        x->e[0].prev = l->shown, x->e[0].prev_lap = l->shown >= 0 ? l->b[l->shown].lap : 0;
        if (l->own)
            own_geometry(t, l, b);
        else
            geometry(t, i);
        ASurfaceTransaction_setBuffer(t, l->sc, b->hb, b->fence);   /* it has the fence now */
        b->fence = -1, b->state = B_PENDING;
        l->pending = k, l->tx = x;
        ASurfaceTransaction_setOnCommit(t, x, committed);
        ASurfaceTransaction_setOnComplete(t, x, completed);
    }
    if (l->told != show) {
        ASurfaceTransaction_setVisibility(t, l->sc, show ? ASURFACE_TRANSACTION_VISIBILITY_SHOW
                                                         : ASURFACE_TRANSACTION_VISIBILITY_HIDE);
        l->told = show;
    }
    ASurfaceTransaction_apply(t);
    ASurfaceTransaction_delete(t);
}

/* On one of Android's threads: the callback, for the server thread. */
static void came(struct tx *x, int what) {
    struct ev *e = malloc(sizeof *e);
    if (!e)
        return;                              /* zrun takes the buffers back after 250 ms */
    e->x = x, e->what = what;
    pthread_mutex_lock(&S.qmu);
    e->next = S.done, S.done = e;
    pthread_mutex_unlock(&S.qmu);
    uint64_t one = 1;
    if (write(S.wake, &one, sizeof one) < 0) {
    }
}

/* (no fences may be asked for at a commit) */
static void committed(void *ctx, ASurfaceTransactionStats *stats) { came(ctx, 1); }

/* the release fences, while the stats last */
static void completed(void *ctx, ASurfaceTransactionStats *stats) {
    struct tx *x = ctx;
    ASurfaceControl **scs = 0;
    size_t n = 0;
    ASurfaceTransactionStats_getASurfaceControls(stats, &scs, &n);
    for (size_t i = 0; i < n; i++)
        for (int j = 0; j < x->n; j++)
            if (scs[i] == x->e[j].sc && x->e[j].fence == -2)
                x->e[j].fence = ASurfaceTransactionStats_getPreviousReleaseFenceFd(stats, scs[i]);
    if (scs)
        ASurfaceTransactionStats_releaseASurfaceControls(scs);
    for (int j = 0; j < x->n; j++)
        if (x->e[j].fence == -2)
            x->e[j].fence = -1;
    came(x, 2);
}

/* The transaction's buffer is the layer's now (taken for the next refresh): the next frame
 * may go. */
static void commit(struct tx *x) {
    struct layer *l = &S.l[x->e[0].layer];
    if (x->detach || x->e[0].epoch != l->epoch || l->tx != x)
        return;
    int k = x->e[0].set;
    l->tx = 0, l->pending = -1;
    if (l->b[k].state == B_PENDING && l->b[k].lap == x->e[0].set_lap) {
        l->b[k].state = B_SHOWN, l->shown = k;
        if (x->e[0].layer == PAGES)
            __atomic_add_fetch(&S.frames, 1, __ATOMIC_RELEASE);
    }
}

/* Presented: the frame it replaced goes back to zrun. */
static void complete(struct tx *x) {
    commit(x);                               /* in case its commit never came */
    for (int j = 0; j < x->n; j++) {
        struct layer *l = &S.l[x->e[j].layer];
        int fence = x->e[j].fence;
        if (x->e[j].epoch != l->epoch) {
            if (fence >= 0)
                close(fence);
            continue;
        }
        if (x->detach) {                     /* off the screen: both go back once the fence says */
            give_back(l, x->e[j].set, x->e[j].set_lap, B_PENDING, fence >= 0 ? dup(fence) : -1);
            give_back(l, x->e[j].prev, x->e[j].prev_lap, B_SHOWN, fence);
            continue;
        }
        give_back(l, x->e[j].prev, x->e[j].prev_lap, B_SHOWN, fence);
    }
}

/* the layer's connection gone (or replaced): its buffers let go, its surface hidden */
static void drop(int i) {
    struct layer *l = &S.l[i];
    if (l->fd >= 0)
        close(l->fd);
    l->fd = -1;
    for (int k = 0; k < NBUF; k++) {
        struct buf *b = &l->b[k];
        if (b->fence >= 0)
            close(b->fence);
        if (b->hb)
            AHardwareBuffer_release(b->hb);  /* the compositor keeps its own hold on one it shows */
        memset(b, 0, sizeof *b);
        b->fence = -1;
    }
    l->w = l->h = 0, l->own = 0, l->nready = 0, l->pending = l->shown = -1, l->tx = 0, l->epoch++;
    l->hidden = 1;
    push(i);
}

static int hello(int fd, const uint32_t *m) {
    int i = (int)m[2];
    uint32_t w = m[3], h = m[4], no[2] = {M_BUFFERS, 0};
    struct layer *l = &S.l[i];
    if (S.failed || w - 1 >= 8192 || h - 1 >= 8192) {
        say(fd, no, sizeof no, -1);
        return 0;
    }
    if (l->fd >= 0) {
        tell("%s: a new connection takes the place of the one before", NAME[i]);
        drop(i);
    }
    if (m[1] == 2) {                         /* zrun's own buffers: none made here */
        uint32_t own[2] = {M_OWN, NBUF};
        if (!say(fd, own, sizeof own, -1))
            return 0;
        l->fd = fd, l->w = (int)w, l->h = (int)h, l->own = 1, l->epoch++;
        for (int k = 0; k < NBUF; k++)
            l->b[k].state = B_FREE, l->b[k].fence = -1, l->b[k].lap = 0;
        l->nready = 0, l->pending = l->shown = -1, l->tx = 0, l->hidden = 0;
        tell("%s: zrun's own buffers, %ux%u, up to %d", NAME[i], w, h, NBUF);
        return 1;
    }
    AHardwareBuffer_Desc d = {.width = w, .height = h, .layers = 1, .format = AHARDWAREBUFFER_FORMAT_R8G8B8A8_UNORM};
    int k = 0;
    for (int overlay = 1; overlay >= 0 && k < NALLOC; overlay--) {
        d.usage = (i == VIDEO ? AHARDWAREBUFFER_USAGE_CPU_WRITE_OFTEN : AHARDWAREBUFFER_USAGE_GPU_FRAMEBUFFER) |
                  AHARDWAREBUFFER_USAGE_GPU_SAMPLED_IMAGE | (overlay ? AHARDWAREBUFFER_USAGE_COMPOSER_OVERLAY : 0);
        for (k = 0; k < NALLOC; k++)
            if (AHardwareBuffer_allocate(&d, &l->b[k].hb)) {
                l->b[k].hb = 0;
                break;
            }
        if (k < NALLOC)
            for (int j = 0; j < k; j++)
                AHardwareBuffer_release(l->b[j].hb), l->b[j].hb = 0;
    }
    uint32_t yes[2] = {M_BUFFERS, NALLOC};
    int ok = k == NALLOC && say(fd, yes, sizeof yes, -1);
    for (k = 0; ok && k < NALLOC; k++)
        ok = !AHardwareBuffer_sendHandleToUnixSocket(l->b[k].hb, fd);
    if (!ok) {
        __android_log_print(ANDROID_LOG_WARN, "zune", "screen: %s: no buffers %ux%u for zrun", NAME[i], w, h);
        say(fd, no, sizeof no, -1);
        for (k = 0; k < NALLOC; k++)
            if (l->b[k].hb)
                AHardwareBuffer_release(l->b[k].hb), l->b[k].hb = 0;
        return 0;
    }
    l->fd = fd, l->w = (int)w, l->h = (int)h, l->epoch++;
    for (k = 0; k < NALLOC; k++)
        l->b[k].state = B_FREE, l->b[k].fence = -1, l->b[k].lap = 0;
    l->nready = 0, l->pending = l->shown = -1, l->tx = 0, l->hidden = 0;
    tell("%s: %d buffers %ux%u for zrun%s", NAME[i], NALLOC, w, h,
         d.usage & AHARDWAREBUFFER_USAGE_COMPOSER_OVERLAY ? "" : " (not for the display's own planes)");
    return 1;
}

static void frame(int i, const uint32_t *m, int len, int fence) {
    struct layer *l = &S.l[i];
    uint32_t k = m[1];
    if (k >= NBUF || !l->b[k].hb) {
        if (fence >= 0)
            close(fence);
        tell("%s: a frame in no buffer (%u)", NAME[i], k);
        return;
    }
    struct buf *b = &l->b[k];
    unready(l, k);                           /* one zrun took back (after 250 ms): its old turn is over */
    if (b->fence >= 0)
        close(b->fence);
    b->state = B_READY, b->lap = m[2], b->fence = fence, b->came = now_ms();
    if (l->own && len >= 56) {
        const int32_t *g = (const int32_t *)m + 4;
        b->crop = (ARect){g[0], g[1], g[2], g[3]}, b->dest = (ARect){g[4], g[5], g[6], g[7]};
        b->transform = g[8], b->space = g[9];
    }
    l->ready[l->nready++] = (int)k;
    l->hidden = 0;
    if (!S.win)
        hold_older(l);
    push(i);
}

/* zrun's buffer for slot k, which comes next on the connection (its own buffers): the
 * slot's earlier one is zrun's again (given back, or taken back by its valve; a frame of it
 * still on the screen stays the compositor's until replaced). */
static int fresh(int i, uint32_t k) {
    struct layer *l = &S.l[i];
    AHardwareBuffer *hb = 0;
    if (!l->own || k >= NBUF || AHardwareBuffer_recvHandleFromUnixSocket(l->fd, &hb) || !hb) {
        tell("%s: a buffer of zrun's didn't come (slot %u)", NAME[i], k);
        if (hb)
            AHardwareBuffer_release(hb);
        return 0;
    }
    struct buf *b = &l->b[k];
    unready(l, k);
    if (b->fence >= 0)
        close(b->fence);
    if (b->hb)
        AHardwareBuffer_release(b->hb);
    b->hb = hb, b->fence = -1, b->lap = 0;
    if (b->state != B_SHOWN && b->state != B_PENDING)
        b->state = B_FREE;
    return 1;
}

static void hide(int i) {
    struct layer *l = &S.l[i];
    while (l->nready)
        unshown(l, l->ready[0]);
    l->hidden = 1;
    push(i);
}

static void words(int i) {
    struct layer *l = &S.l[i];
    while (l->fd >= 0) {
        uint32_t m[WORDS];
        int fence, r = hear(l->fd, m, &fence);
        if (r == 0)
            return;
        if (r < 0) {
            __android_log_print(ANDROID_LOG_INFO, "zune", "screen: %s: zrun's end closed", NAME[i]);
            drop(i);
            return;
        }
        if (r >= 12 && m[0] == M_FRAME)
            frame(i, m, r, fence);
        else if (r >= 8 && m[0] == M_NEW) {
            if (fence >= 0)
                close(fence);
            if (!fresh(i, m[1])) {
                drop(i);
                return;
            }
        } else {
            if (fence >= 0)
                close(fence);
            if (r >= 4 && m[0] == M_HIDE)
                hide(i);
        }
    }
}

static void first_words(int c) {
    int fd = S.conn[c], fence;
    uint32_t m[WORDS];
    int r = hear(fd, m, &fence);
    if (fence >= 0)
        close(fence);
    if (r == 0)
        return;
    S.conn[c] = -1;
    if (r < 24 || m[0] != M_HELLO || m[2] >= LAYERS || (m[1] != 1 && !(m[1] == 2 && m[2] == VIDEO)) || !hello(fd, m))
        close(fd);
}

static void *serve(void *arg) {
    for (;;) {
        struct pollfd q[2 + MAXCONN + LAYERS];
        int who[2 + MAXCONN + LAYERS], n = 0, timeout = -1;
        pthread_mutex_lock(&S.mu);
        q[n] = (struct pollfd){S.listen, POLLIN, 0}, who[n++] = -1;
        q[n] = (struct pollfd){S.wake, POLLIN, 0}, who[n++] = -2;
        for (int c = 0; c < MAXCONN; c++)
            if (S.conn[c] >= 0)
                q[n] = (struct pollfd){S.conn[c], POLLIN, 0}, who[n++] = c;
        int64_t t = now_ms();
        for (int i = 0; i < LAYERS; i++) {
            if (S.l[i].fd >= 0)
                q[n] = (struct pollfd){S.l[i].fd, POLLIN, 0}, who[n++] = 100 + i;
            for (int k = 0; k < NBUF; k++)
                if (S.l[i].b[k].state == B_HELD) {
                    int64_t left = S.l[i].b[k].came + HOLD_MS - t;
                    int ms = left < 0 ? 0 : (int)left;
                    if (timeout < 0 || ms < timeout)
                        timeout = ms;
                }
        }
        pthread_mutex_unlock(&S.mu);
        poll(q, (nfds_t)n, timeout);
        pthread_mutex_lock(&S.mu);
        for (int j = 0; j < n; j++) {
            if (!q[j].revents)
                continue;
            if (who[j] == -1) {
                int fd = accept4(S.listen, 0, 0, SOCK_CLOEXEC), c = 0;
                while (fd >= 0 && c < MAXCONN && S.conn[c] >= 0)
                    c++;
                if (fd >= 0 && c < MAXCONN)
                    S.conn[c] = fd;
                else if (fd >= 0)
                    close(fd);
            } else if (who[j] == -2) {
                uint64_t v;
                if (read(S.wake, &v, sizeof v) < 0) {
                }
            } else if (who[j] < 100) {
                if (S.conn[who[j]] == q[j].fd)
                    first_words(who[j]);
            } else if (S.l[who[j] - 100].fd == q[j].fd)
                words(who[j] - 100);
        }
        pthread_mutex_lock(&S.qmu);
        struct ev *d = S.done, *in_order = 0;
        S.done = 0;
        pthread_mutex_unlock(&S.qmu);
        while (d) {                          /* oldest first */
            struct ev *next = d->next;
            d->next = in_order, in_order = d, d = next;
        }
        while (in_order) {
            struct ev *next = in_order->next;
            struct tx *x = in_order->x;
            if (in_order->what == 1)
                commit(x);
            else
                complete(x);
            if ((x->got |= in_order->what) == x->want)
                free(x);
            free(in_order);
            in_order = next;
        }
        t = now_ms();
        for (int i = 0; i < LAYERS; i++)
            for (int k = 0; k < NBUF; k++)
                if (S.l[i].b[k].state == B_HELD && S.l[i].b[k].came + HOLD_MS <= t)
                    give_back(&S.l[i], k, S.l[i].b[k].lap, B_HELD, -1);
        for (int i = 0; i < LAYERS; i++) {
            if (S.failed && S.l[i].fd >= 0)
                drop(i);                     /* zrun goes the old way */
            push(i);
        }
        pthread_mutex_unlock(&S.mu);
    }
    return arg;
}

/* 1049: the pages and the HUD ask Android for the screen's top refresh rate (the Pixel 7's
 * 90 Hz), which it may otherwise lower to 60 for them; the video keeps its own. */
static void rate(ASurfaceTransaction *t) {
    for (int i = 0; i < LAYERS && S.hz > 0; i++)
        if (i != VIDEO && S.l[i].sc)
            ASurfaceTransaction_setFrameRate(t, S.l[i].sc, S.hz, ANATIVEWINDOW_FRAME_RATE_COMPATIBILITY_DEFAULT);
}

/* the layers off the screen (the surface is going): what they show goes back to zrun once
 * the compositor has let go, except each layer's newest frame, kept ready to show at the
 * next attach (the firmware draws nothing new while the screen stays still: the app came
 * back to a blank screen until a scroll) (mu held) */
static void unattach(void) {
    if (!S.win)
        return;
    ASurfaceTransaction *t = ASurfaceTransaction_create();
    struct tx *x = calloc(1, sizeof *x);
    if (t && x) {
        x->detach = 1, x->want = 2;
        for (int i = 0; i < LAYERS; i++) {
            struct layer *l = &S.l[i];
            if (!l->sc)
                continue;
            int keep = l->nready ? -1 : l->pending >= 0 ? l->pending : l->shown;
            ASurfaceTransaction_reparent(t, l->sc, 0);
            x->e[x->n].layer = i, x->e[x->n].epoch = l->epoch, x->e[x->n].sc = l->sc, x->e[x->n].fence = -2;
            x->e[x->n].set = l->pending != keep ? l->pending : -1;
            x->e[x->n].set_lap = l->pending >= 0 ? l->b[l->pending].lap : 0;
            x->e[x->n].prev = l->shown != keep ? l->shown : -1;
            x->e[x->n].prev_lap = l->shown >= 0 ? l->b[l->shown].lap : 0;
            x->n++;
            if (keep >= 0) {                 /* its content stays: shown again, no fence to wait for */
                l->b[keep].state = B_READY, l->b[keep].fence = -1;
                l->ready[l->nready++] = keep;
            }
        }
        if (S.back)
            ASurfaceTransaction_reparent(t, S.back, 0);
        ASurfaceTransaction_setOnComplete(t, x, completed);
        ASurfaceTransaction_apply(t);
    } else
        free(x);
    if (t)
        ASurfaceTransaction_delete(t);
    for (int i = 0; i < LAYERS; i++) {
        struct layer *l = &S.l[i];
        if (l->sc)
            ASurfaceControl_release(l->sc);
        l->sc = 0, l->pending = -1, l->tx = 0, l->shown = -1;
        hold_older(l);
    }
    if (S.back)
        ASurfaceControl_release(S.back), S.back = 0;
    ANativeWindow_release(S.win), S.win = 0;
}

JNIEXPORT jboolean JNICALL Java_zune_host_Zscreen_listen(JNIEnv *env, jobject self, jstring jname) {
    pthread_mutex_lock(&S.mu);
    if (S.listen < 0) {
        for (int c = 0; c < MAXCONN; c++)
            S.conn[c] = -1;
        for (int i = 0; i < LAYERS; i++) {
            S.l[i].fd = -1, S.l[i].pending = S.l[i].shown = -1, S.l[i].told = -1;
            for (int k = 0; k < NBUF; k++)
                S.l[i].b[k].fence = -1;
        }
        const char *name = (*env)->GetStringUTFChars(env, jname, 0);
        struct sockaddr_un a = {.sun_family = AF_UNIX};
        size_t len = name ? strlen(name) : 0;
        int fd = -1;
        if (name && len + 1 < sizeof a.sun_path) {
            memcpy(a.sun_path + 1, name, len);   /* abstract: a zero byte, then the name */
            fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
            if (fd >= 0 && (bind(fd, (struct sockaddr *)&a, (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + len)) ||
                            listen(fd, MAXCONN)))
                close(fd), fd = -1;
        }
        if (name)
            (*env)->ReleaseStringUTFChars(env, jname, name);
        S.wake = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
        pthread_t th;
        if (fd >= 0 && S.wake >= 0 && !pthread_create(&th, 0, serve, 0)) {
            pthread_detach(th);
            S.listen = fd;
        } else {
            __android_log_print(ANDROID_LOG_WARN, "zune", "screen: no socket for zrun (errno %d)", errno);
            if (fd >= 0)
                close(fd);
        }
    }
    int on = S.listen >= 0;
    pthread_mutex_unlock(&S.mu);
    return on;
}

/* The layers onto the SurfaceView's surface (again when it is another one: a surface
 * changed or an activity made again; nothing when it is the same). */
JNIEXPORT void JNICALL Java_zune_host_Zscreen_attach(JNIEnv *env, jobject self, jobject surface) {
    ANativeWindow *w = ANativeWindow_fromSurface(env, surface);
    if (!w)
        return;
    pthread_mutex_lock(&S.mu);
    if (w == S.win) {
        pthread_mutex_unlock(&S.mu);
        ANativeWindow_release(w);
        return;
    }
    unattach();
    ASurfaceControl *sc[LAYERS] = {0}, *back = ASurfaceControl_createFromWindow(w, "zune backdrop");
    int ok = back != 0;
    for (int i = 0; i < LAYERS && ok; i++)
        ok = (sc[i] = ASurfaceControl_createFromWindow(w, SURFACE[i])) != 0;
    if (!ok) {
        tell("no surfaces of the app's own (SurfaceControl), so the frames go the old way");
        for (int i = 0; i < LAYERS; i++)
            if (sc[i])
                ASurfaceControl_release(sc[i]);
        if (back)
            ASurfaceControl_release(back);
        ANativeWindow_release(w);
        S.failed = 1;
        uint64_t one = 1;
        if (write(S.wake, &one, sizeof one) < 0) {
        }
        pthread_mutex_unlock(&S.mu);
        return;
    }
    S.win = w, S.back = back;
    ASurfaceTransaction *t = ASurfaceTransaction_create();
    if (t) {
        ASurfaceTransaction_setColor(t, back, 0, 0, 0, 1, ADATASPACE_SRGB);
        ASurfaceTransaction_setZOrder(t, back, -1);
    }
    for (int i = 0; i < LAYERS; i++) {
        S.l[i].sc = sc[i], S.l[i].told = -1;
        if (t) {
            ASurfaceTransaction_setZOrder(t, sc[i], Z[i]);
            ASurfaceTransaction_setBufferDataSpace(t, sc[i], ADATASPACE_SRGB);
            geometry(t, i);
        }
    }
    if (t) {
        rate(t);
        ASurfaceTransaction_apply(t);
        ASurfaceTransaction_delete(t);
    }
    for (int i = 0; i < LAYERS; i++)
        push(i);
    pthread_mutex_unlock(&S.mu);
}

JNIEXPORT void JNICALL Java_zune_host_Zscreen_rate(JNIEnv *env, jobject self, jfloat hz) {
    pthread_mutex_lock(&S.mu);
    if (hz != S.hz) {
        S.hz = hz;
        ASurfaceTransaction *t = S.win ? ASurfaceTransaction_create() : 0;
        if (t) {
            rate(t);
            ASurfaceTransaction_apply(t);
            ASurfaceTransaction_delete(t);
        }
        tell("the layers ask for %g frames a second", (double)hz);
    }
    pthread_mutex_unlock(&S.mu);
}

/* The layers off the surface going away, if they are on it. */
JNIEXPORT void JNICALL Java_zune_host_Zscreen_detach(JNIEnv *env, jobject self, jobject surface) {
    ANativeWindow *w = ANativeWindow_fromSurface(env, surface);
    pthread_mutex_lock(&S.mu);
    if (w && w == S.win)
        unattach();
    pthread_mutex_unlock(&S.mu);
    if (w)
        ANativeWindow_release(w);
}

JNIEXPORT void JNICALL Java_zune_host_Zscreen_place(JNIEnv *env, jobject self, jint left, jint top, jint right,
                                                     jint bottom) {
    pthread_mutex_lock(&S.mu);
    ARect a = {left, top, right, bottom};
    if (right > left && bottom > top &&
        (!S.placed || a.left != S.at.left || a.top != S.at.top || a.right != S.at.right || a.bottom != S.at.bottom)) {
        S.at = a, S.placed = 1;
        ASurfaceTransaction *t = S.win ? ASurfaceTransaction_create() : 0;
        if (t) {
            for (int i = 0; i < LAYERS; i++)
                geometry(t, i);
            ASurfaceTransaction_apply(t);
            ASurfaceTransaction_delete(t);
        }
    }
    pthread_mutex_unlock(&S.mu);
}

JNIEXPORT jint JNICALL Java_zune_host_Zscreen_frames(JNIEnv *env, jobject self) {
    return __atomic_load_n(&S.frames, __ATOMIC_ACQUIRE);
}
