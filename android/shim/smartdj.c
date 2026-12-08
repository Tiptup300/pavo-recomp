/* Smart DJ without the network (QUEUE.md 1020: the owner's choice, local with the network
 * off): the network service's requests it takes, for the stand-in (devices.c).
 *
 * How gemstone asks for a mix (GemNowPlayingMusicMainScene, Smart DJ):
 *   - at start it looks up the endpoints "Marketplace" and "InboxUpdate" (ZNE request
 *     0x27, FUN_0007feac: the name at +12; the endpoint's handle out at +24) and gives each
 *     a semaphore (request 0x3d, FUN_0001d4c0: endpoint +12, process +16, semaphore +20,
 *     message +24), and it stops at the first that fails; its main loop (FUN_0001ff98)
 *     broadcasts 0x18000002 with payload 0 when the Marketplace one is released
 *     (FUN_0001d8e8);
 *   - the scene shows "picking music", clears the queues (ZME0 playback request 5), puts a
 *     seed song (one of the album's or artist's picked, FUN_000833b0) in the Smart DJ
 *     queue, type 6 (request 10, FUN_00050410), and starts an op of kind 0x40045 on a
 *     Marketplace endpoint (request 0x26, FUN_00051138: endpoint +12, kind +16, args +20
 *     (a block freed when the request returns: +0x10 the item picked, +0x14 the seed, +0x18
 *     the queue's type), args size +24, flags +28; the op's handle out at +32);
 *   - on 0x18000002 it asks the op's state (request 0x1f, FUN_00050970: op +12, state out
 *     at +16, result at +24): 4 or 8 ends the wait, and result 0 opens Now Playing.
 * The service answers each request with a number (znet_serv's ZNE_IOControl, 0x41a6f2c8):
 * 0, the device call succeeds; anything else, it fails with that as the last error. 0x27
 * answers 1 for an endpoint found, 0 for none (FUN_0007feac). Request 0x21 closes a handle.
 *
 * znet_serv keeps a Smart DJ store of its own (SmartDJStore.dat) and opens ZME0: to fill
 * the queue. Here the mix is the phone's songs, chosen in services.exe, where the library
 * fill keeps their tags (library.c): the seed's artist and its genre, shuffled, one of the
 * artist's to two of the genre's while both last, then the rest of the library up to
 * MIN_MIX; MAX_MIX at most. They go into the queue from the asking thread, as the scene's
 * own requests do (zmedia_serv FUN_41a313d8 lets only a queue's owner thread change it,
 * when it has one): playback request 0xc (type +12, id +16, position +20, 0xffffffff for
 * the end; FUN_000753e4). Then the op is done (state 4, result 0) and the semaphore is
 * released.
 *
 * Each of gemstone's other uses of the Marketplace endpoint (16 callers of FUN_0001c410)
 * is an op of another kind; it fails to start with "not found" (0x80070490), the answer
 * those callers got from the endpoint lookup before. */
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include "shim.h"

uint32_t shim_CreateFileW(uint32_t name, uint32_t access, uint32_t share, uint32_t sa, uint32_t disp, uint32_t flags,
                          uint32_t tmpl);
uint32_t shim_DeviceIoControl(uint32_t h, uint32_t code, uint32_t in, uint32_t nin, uint32_t out, uint32_t nout,
                              uint32_t nret, uint32_t overlapped);
uint32_t shim_ReleaseSemaphore(uint32_t h, uint32_t n, uint32_t prev);
int z_library_tags(int i, uint32_t *id, const char **artist, const char **genre);   /* library.c */

#define FIND_ENDPOINT 0x27u
#define START_OP      0x26u
#define OP_STATE      0x1fu
#define CLOSE         0x21u
#define NOTIFY        0x3du
#define FOUND         1u
#define NOT_FOUND     0x80070490u
#define OP_SMART_DJ   0x40045u
#define OP_DONE       4u
#define ZME_PLAYBACK  0x201u
#define ZME_INSERT    0xcu
#define T_SMART_DJ    6u
#define MIN_MIX       30
#define MAX_MIX       100

static const char *const names[] = {"Marketplace", "InboxUpdate"};
#define NENDPOINTS 2
#define ENDPOINT(i) (0x4e450001u + (i))     /* "NE": made-up handles, never memory */
#define MAX_OPS 16

struct op { uint32_t handle, state, result; };
static struct net {
    pthread_mutex_t lock;
    uint32_t semaphore[NENDPOINTS];          /* from request 0x3d */
    struct op ops[MAX_OPS];
    uint32_t made;                           /* ops so far: the next one's handle */
} *N;

__attribute__((constructor)) static void init(void) {
    N = z_shalloc(sizeof *N);
    z_shared_mutex(&N->lock);
}

static int endpoint_of(uint32_t h) { return h >= ENDPOINT(0) && h < ENDPOINT(NENDPOINTS) ? (int)(h - ENDPOINT(0)) : -1; }

static int named(uint32_t name, const char *ascii) {
    const uint16_t *w = W16(name);
    size_t i = 0;
    for (; ascii[i]; i++)
        if (w[i] != (uint8_t)ascii[i])
            return 0;
    return !w[i];
}

/* ---- the mix, in services.exe ---- */

struct pick {
    uint32_t seed, n;
    uint32_t ids[MAX_MIX];
    int by_artist, of_genre, others;
    char artist[64], genre[64];
};

static uint32_t rnd(uint32_t *x) {           /* xorshift32 */
    *x ^= *x << 13, *x ^= *x >> 17, *x ^= *x << 5;
    return *x;
}

static void shuffle(uint32_t *a, int n, uint32_t *x) {
    for (int i = n - 1; i > 0; i--) {
        int j = (int)(rnd(x) % (uint32_t)(i + 1));
        uint32_t t = a[i];
        a[i] = a[j], a[j] = t;
    }
}

static uint32_t pick_here(void *p) {
    struct pick *k = p;
    const char *artist = 0, *genre = 0, *a, *g;
    uint32_t id;
    int count = 0;
    for (int i = 0; z_library_tags(i, &id, &a, &g); i++, count++)
        if (id == k->seed)
            artist = a, genre = g;
    if (!artist)
        return 0;
    snprintf(k->artist, sizeof k->artist, "%s", artist);
    snprintf(k->genre, sizeof k->genre, "%s", genre);
    uint32_t *pool[3];                       /* the artist's, the genre's, the rest */
    int n[3] = {0, 0, 0};
    for (int j = 0; j < 3; j++)
        pool[j] = malloc(sizeof(uint32_t) * (size_t)(count ? count : 1));
    for (int i = 0; z_library_tags(i, &id, &a, &g); i++) {
        if (id >> 24 != 1 || id == k->seed)  /* songs only (videos are 0x02...) */
            continue;
        int j = *artist && !strcasecmp(a, artist) ? 0 : *genre && !strcasecmp(g, genre) ? 1 : 2;
        pool[j][n[j]++] = id;
    }
    uint32_t x = (uint32_t)time(0) ^ k->seed ^ 0x9e3779b9u;
    for (int j = 0; j < 3; j++)
        shuffle(pool[j], n[j], &x);
    int used[3] = {0, 0, 0};
    while (k->n < MAX_MIX && (used[0] < n[0] || used[1] < n[1])) {
        int j = used[0] < n[0] && (used[1] >= n[1] || k->n % 3 == 0) ? 0 : 1;
        k->ids[k->n++] = pool[j][used[j]++];
    }
    while (k->n < MIN_MIX && used[2] < n[2])
        k->ids[k->n++] = pool[2][used[2]++];
    k->by_artist = used[0], k->of_genre = used[1], k->others = used[2];
    for (int j = 0; j < 3; j++)
        free(pool[j]);
    return 1;
}

/* ---- the queue, from the asking thread ---- */

static uint32_t zme = INVALID_HANDLE_VALUE;  /* this process's ZME0: */

static int queue(uint32_t type, const uint32_t *ids, uint32_t n) {
    if (zme == INVALID_HANDLE_VALUE) {
        uint32_t name = z_alloc(16);
        memcpy(Z_MEM(name), u"ZME0:", 12);
        zme = shim_CreateFileW(name, 0xc0000000u, 3, 0, 3, 0, 0);
        z_free(name);
        if (zme == INVALID_HANDLE_VALUE)
            return (int)n;
    }
    uint32_t r = z_alloc(0x18);
    int failed = 0;
    for (uint32_t i = 0; i < n; i++) {
        memset(Z_MEM(r), 0, 0x18);
        ((uint16_t *)Z_MEM(r))[0] = ZME_INSERT;
        U32(r)[3] = type;
        U32(r)[4] = ids[i];
        U32(r)[5] = 0xffffffffu;
        failed += !shim_DeviceIoControl(zme, ZME_PLAYBACK, r, 0x18, 0, 0, 0, 0) || (int32_t)U32(r)[1] < 0;
    }
    z_free(r);
    return failed;
}

static uint32_t smart_dj(uint32_t args, uint32_t size) {
    uint32_t seed = size >= 0x1c ? U32(args)[5] : 0, type = size >= 0x1c ? U32(args)[6] : 0;
    if (type < 1 || type > 7)
        type = T_SMART_DJ;
    struct pick *k = z_shalloc(sizeof *k);
    k->seed = seed;
    int found = seed && z_call_in(0, pick_here, k);
    int failed = queue(type, k->ids, k->n);
    fprintf(stderr, "zrt: smartdj: seed 0x%08x (%s%s%s, %s): %u songs, %d by the artist, %d of the genre, %d others; "
            "%d not queued\n", seed, found ? "\"" : "", found ? k->artist : "not in the library", found ? "\"" : "",
            *k->genre ? k->genre : "no genre", k->n, k->by_artist, k->of_genre, k->others, failed);
    z_shfree(k);
    return 0;                                /* the op's result: done */
}

/* ---- the requests ---- */

int z_net_request(uint32_t buf, uint32_t n, uint32_t *hr, uint32_t *answer) {
    uint32_t req = buf && n >= 2 ? ((uint16_t *)Z_MEM(buf))[0] : 0xffff;
    uint32_t *w = buf ? U32(buf) : 0;
    if (req == FIND_ENDPOINT && n >= 0x20 && w[3]) {
        for (int i = 0; i < NENDPOINTS; i++)
            if (named(w[3], names[i])) {
                w[6] = ENDPOINT(i);
                *hr = 0, *answer = FOUND;
                return 1;
            }
        return 0;                            /* not found, as before */
    }
    if (req == NOTIFY && n >= 0x1c && endpoint_of(w[3]) >= 0) {
        pthread_mutex_lock(&N->lock);
        N->semaphore[endpoint_of(w[3])] = w[5];
        pthread_mutex_unlock(&N->lock);
        *hr = 0, *answer = 0;
        return 1;
    }
    if (req == START_OP && n >= 0x28 && endpoint_of(w[3]) >= 0) {
        if (w[4] != OP_SMART_DJ) {
            *answer = NOT_FOUND;
            return 1;
        }
        uint32_t result = smart_dj(w[5], w[6]);
        pthread_mutex_lock(&N->lock);
        struct op *o = 0;
        for (int i = 0; i < MAX_OPS && !o; i++)
            if (!N->ops[i].handle)
                o = &N->ops[i];
        if (!o)                              /* never closed: the oldest goes */
            o = &N->ops[N->made % MAX_OPS];
        *o = (struct op){0x4e4f0000u + ++N->made, OP_DONE, result};
        w[8] = o->handle;
        uint32_t sem = N->semaphore[endpoint_of(w[3])];
        pthread_mutex_unlock(&N->lock);
        if (sem)
            shim_ReleaseSemaphore(sem, 1, 0);
        *hr = 0, *answer = 0;
        return 1;
    }
    if ((req == OP_STATE && n >= 0x20) || (req == CLOSE && n >= 0x10)) {
        pthread_mutex_lock(&N->lock);
        struct op *o = 0;
        for (int i = 0; i < MAX_OPS && !o && w[3]; i++)
            if (N->ops[i].handle == w[3])
                o = &N->ops[i];
        if (o && req == OP_STATE)
            w[4] = o->state, w[6] = o->result;
        else if (o)
            o->handle = 0;
        pthread_mutex_unlock(&N->lock);
        if (!o && endpoint_of(w[3]) < 0)
            return 0;
        *hr = 0, *answer = 0;
        return 1;
    }
    return 0;
}
