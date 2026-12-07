/* DirectShow's filter graph (CLSID_FilgraphManager) over Android's OpenSL ES audio player
 * (step 7, music plays).
 *
 * zmedia_serv's audio player (FUN_41a44ddc) makes the graph, then (FUN_41a44b1c) asks it
 * for IMediaControl (+0x10c8), IMediaSeeking (+0x10cc) and IMediaEventEx (+0x10d0), whose
 * SetNotifyWindow (+0x34) names the window and message (0x2400) for the graph's events;
 * IGraphBuilder::RenderFile (+0x34, FUN_41a44bfc) the song's file; then walks the graph's
 * filters (EnumFilters +0x14, FUN_41a49664) for the one with IBasicAudio (+0x10d4: volume
 * +0x1c, get +0x20) and for optional others it does without. After that: Run, Pause, Stop
 * and GetState on IMediaControl, GetDuration (+0x28), GetCurrentPosition (+0x30) and
 * SetPositions (+0x38) on IMediaSeeking, and EC_COMPLETE through the event window when the
 * song ends.
 *
 * So the graph here is one object with those interfaces and one filter (the "renderer",
 * IBaseFilter and IBasicAudio). RenderFile reads the song's id from its name (the media
 * service's Content\%04x\%02x\%02x.ext, FUN_41a27324) and plays the host file the library
 * list gave for it (library.c); a name of another form is opened as a path under $ZFS.
 * Times are DirectShow's 100 ns units, volumes its hundredths of a dB (OpenSL ES's
 * millibels: the same). A song plays at IBasicAudio's volume plus the device's
 * (waveOutSetVolume, wave.c: zam_serv's volume buttons, FUN_4189e544), set again whenever
 * either changes; the device's is checked whenever the position is read, as Now Playing
 * does every second, since it may change in another process.
 *
 * Every object lives in the region: [0] reference count, [1] kind, [2..3] a host pointer
 * (the graph's player; the renderer's and the enumerator's graph is [2]), then its
 * interfaces at 16 + 8 k, each [vtable, the object]. Methods are host functions at
 * made-up addresses from Z_DSHOW_LO, as imaging.c's are. With ZDSHOWTRACE set, the
 * thread that reads the song's end logs its next 400 indirect calls (z_call_log). */
#include <SLES/OpenSLES.h>
#include <SLES/OpenSLES_Android.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "shim.h"

uint32_t shim_PostMessageW(uint32_t hwnd, uint32_t msg, uint32_t wp, uint32_t lp);
uint32_t shim_CreateEventW(uint32_t sa, uint32_t manual, uint32_t initial, uint32_t name);
uint32_t shim_EventModify(uint32_t h, uint32_t fn);
const char *z_library_song(uint32_t id, uint32_t *ms);
int32_t z_wave_volume(void);

#define S_FALSE        1u
#define E_NOTIMPL      0x80004001u
#define E_NOINTERFACE  0x80004002u
#define E_POINTER      0x80004003u
#define E_ABORT        0x80004004u
#define E_FAIL         0x80004005u
#define E_OUTOFMEMORY  0x8007000eu
#define E_INVALIDARG   0x80070057u
#define VFW_E_NOT_FOUND 0x80040216u
#define VFW_E_CANNOT_RENDER 0x80040218u
#define EC_COMPLETE    1u

typedef uint8_t guid[16];
#define G(d1, d2, d3, b0, b1, b2, b3, b4, b5, b6, b7) \
    {(d1) & 0xff, (d1) >> 8 & 0xff, (d1) >> 16 & 0xff, (uint32_t)(d1) >> 24, (d2) & 0xff, (d2) >> 8, (d3) & 0xff, \
     (d3) >> 8, b0, b1, b2, b3, b4, b5, b6, b7}
#define DSG(d1) G(d1, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70)
static const guid CLSID_FilgraphManager = G(0xe436ebb3, 0x524f, 0x11ce, 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
static const guid IID_IUnknown = G(0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46);
static const guid IID_IPersist = G(0x0000010c, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46);
static const guid IID_IFilterGraph = DSG(0x56a8689f), IID_IGraphBuilder = DSG(0x56a868a9),
                  IID_IMediaControl = DSG(0x56a868b1), IID_IMediaEvent = DSG(0x56a868b6),
                  IID_IMediaEventEx = DSG(0x56a868c0), IID_IBasicAudio = DSG(0x56a868b3),
                  IID_IBaseFilter = DSG(0x56a86895), IID_IMediaFilter = DSG(0x56a86899);
static const guid IID_IMediaSeeking = G(0x36b73880, 0xc2c8, 0x11cf, 0x8b, 0x46, 0x00, 0x80, 0x5f, 0x6c, 0xef, 0x60);
static const guid TIME_FORMAT_MEDIA_TIME = G(0x7b785574, 0x8c82, 0x11cf, 0xbc, 0x0c, 0x00, 0xaa, 0x00, 0xac, 0x74, 0xf6);

enum { GRAPH = 1, RENDERER, ENUM };
/* each kind's interfaces, in order (the first also answers IUnknown) */
static const guid *const ifaces[][4] = {
    [GRAPH] = {&IID_IGraphBuilder, &IID_IMediaControl, &IID_IMediaSeeking, &IID_IMediaEventEx},
    [RENDERER] = {&IID_IBaseFilter, &IID_IBasicAudio},
};
static uint32_t vts[4][4];                   /* each kind's interfaces' vtables */

/* the player behind a graph */
struct player {
    pthread_mutex_t lock;
    SLObjectItf obj;
    SLPlayItf play;
    SLSeekItf seek;
    SLVolumeItf vol;
    int fd;
    uint32_t ms;                             /* the song's length (ms), 0 until known */
    uint32_t state;                          /* 0 stopped, 1 paused, 2 running */
    uint32_t hwnd, msg, instance, event;     /* SetNotifyWindow, GetEventHandle */
    int complete;                            /* an EC_COMPLETE not yet read */
    int32_t volume;                          /* IBasicAudio's, kept for the next song */
    int32_t level;                           /* the level set on the player */
};

static SLObjectItf engine_obj, mix;
static SLEngineItf engine;

static uint32_t *O(uint32_t p) { return U32(p); }
static uint32_t base(uint32_t self) { return O(self)[1]; }   /* an interface's object */
static struct player *P(uint32_t obj) {
    struct player *p;
    memcpy(&p, &O(obj)[2], sizeof p);
    return p;
}
static uint32_t iface(uint32_t obj, int k) { return obj + 16 + 8u * (uint32_t)k; }
static uint32_t graph_of(uint32_t self) {    /* the graph behind any interface */
    uint32_t o = base(self);
    return O(o)[1] == GRAPH ? o : O(o)[2];
}
static void put64(uint32_t at, uint64_t v) { U32(at)[0] = (uint32_t)v, U32(at)[1] = (uint32_t)(v >> 32); }
static uint64_t get64(uint32_t at) { return U32(at)[0] | (uint64_t)U32(at)[1] << 32; }

static void engine_init(void) {
    SLresult r = slCreateEngine(&engine_obj, 0, 0, 0, 0, 0);
    if (r == SL_RESULT_SUCCESS)
        r = (*engine_obj)->Realize(engine_obj, SL_BOOLEAN_FALSE);
    if (r == SL_RESULT_SUCCESS)
        r = (*engine_obj)->GetInterface(engine_obj, SL_IID_ENGINE, &engine);
    if (r == SL_RESULT_SUCCESS)
        r = (*engine)->CreateOutputMix(engine, &mix, 0, 0, 0);
    if (r == SL_RESULT_SUCCESS)
        r = (*mix)->Realize(mix, SL_BOOLEAN_FALSE);
    if (r != SL_RESULT_SUCCESS)
        fprintf(stderr, "zrt: dshow: OpenSL ES doesn't start (%u)\n", (unsigned)r), engine = 0;
}

static uint32_t make(int kind, int n, uint32_t graph) {
    uint32_t o = z_calloc(16 + 8u * (uint32_t)n);
    if (!o)
        return 0;
    O(o)[0] = 1, O(o)[1] = (uint32_t)kind, O(o)[2] = graph;
    for (int k = 0; k < n; k++)
        U32(iface(o, k))[0] = vts[kind][k], U32(iface(o, k))[1] = o;
    return o;
}

static void set_level(struct player *p, int force) {   /* p is locked */
    int32_t mb = p->volume + z_wave_volume();
    if (mb < SL_MILLIBEL_MIN)
        mb = SL_MILLIBEL_MIN;
    if (p->vol && (force || mb != p->level)) {
        (*p->vol)->SetVolumeLevel(p->vol, (SLmillibel)mb);
        fprintf(stderr, "zrt: dshow: volume %d mB\n", (int)mb);
    }
    p->level = mb;
}

static void unload(struct player *p) {       /* the song's player, if any; p is locked */
    if (p->obj)
        (*p->obj)->Destroy(p->obj);
    if (p->fd >= 0)
        close(p->fd);
    p->obj = 0, p->play = 0, p->seek = 0, p->vol = 0, p->fd = -1, p->ms = 0, p->state = 0, p->complete = 0;
}

/* ---- IUnknown ---- */
static uint32_t m_addref(uint32_t self) { return __atomic_add_fetch(&O(base(self))[0], 1, __ATOMIC_RELAXED); }

static uint32_t m_release(uint32_t self) {
    uint32_t o = base(self), n = __atomic_sub_fetch(&O(o)[0], 1, __ATOMIC_RELAXED);
    if (n)
        return n;
    if (O(o)[1] == GRAPH) {
        struct player *p = P(o);
        pthread_mutex_lock(&p->lock);
        unload(p);
        pthread_mutex_unlock(&p->lock);
        if (p->event)
            shim_CloseHandle(p->event);
        pthread_mutex_destroy(&p->lock);
        free(p);
    } else if (O(o)[2]) {
        m_release(iface(O(o)[2], 0));        /* the graph the filter or enumerator holds */
    }
    z_free(o);
    return 0;
}

static uint32_t m_qi(uint32_t self, uint32_t iid, uint32_t out) {
    if (!out)
        return E_POINTER;
    uint32_t o = base(self), kind = O(o)[1];
    const guid *g = (const guid *)Z_MEM(iid);
    int k = -1;
    if (!memcmp(g, IID_IUnknown, 16))
        k = 0;
    else if (kind == GRAPH && !memcmp(g, IID_IFilterGraph, 16))
        k = 0;
    else if (kind == GRAPH && !memcmp(g, IID_IMediaEvent, 16))
        k = 3;
    else if (kind == RENDERER && (!memcmp(g, IID_IPersist, 16) || !memcmp(g, IID_IMediaFilter, 16)))
        k = 0;
    else
        for (int i = 0; i < 4 && kind < ENUM; i++)
            if (ifaces[kind][i] && !memcmp(g, ifaces[kind][i], 16))
                k = i;
    if (k < 0) {
        *U32(out) = 0;
        return E_NOINTERFACE;
    }
    m_addref(self);
    *U32(out) = iface(o, k);
    return 0;
}

static uint32_t m_notimpl(void) { return E_NOTIMPL; }
static uint32_t m_ok(void) { return 0; }

/* ---- IGraphBuilder ---- */
static uint32_t g_enumfilters(uint32_t self, uint32_t out) {
    if (!out)
        return E_POINTER;
    uint32_t g = graph_of(self), e = make(ENUM, 1, g);
    if (!e)
        return E_OUTOFMEMORY;
    m_addref(iface(g, 0));
    *U32(out) = iface(e, 0);
    return 0;
}

static uint32_t g_findfilter(uint32_t self, uint32_t name, uint32_t out) {
    if (out)
        *U32(out) = 0;
    return VFW_E_NOT_FOUND;
}

/* the host file for a firmware name: the library's file for a Content\ name, else $ZFS/name */
static int file_for(uint32_t name, char *path, size_t size, uint32_t *ms) {
    char a[600];
    size_t n = 0;
    for (uint16_t *w = W16(name); *w && n < sizeof a - 1; w++)
        a[n++] = *w == '\\' ? '/' : *w < 0x80 ? (char)*w : '_';
    a[n] = 0;
    char *c = strstr(a, "Content/");
    unsigned hi, mid, lo;
    if (c && sscanf(c + 8, "%x/%x/%2x", &hi, &mid, &lo) == 3) {
        uint32_t id = hi << 16 | (mid & 0xff) << 8 | (lo & 0xff);
        const char *f = z_library_song(id, ms);
        if (!f || !*f) {
            fprintf(stderr, "zrt: dshow: no file for song 0x%08x (%s)\n", id, a);
            return 0;
        }
        snprintf(path, size, "%s", f);
        return 1;
    }
    const char *r = getenv("ZFS");
    snprintf(path, size, "%s/%s", r ? r : ".", a[0] == '/' ? a + 1 : a);
    *ms = 0;
    return 1;
}

static void on_play(SLPlayItf caller, void *ctx, SLuint32 event) {
    struct player *p = ctx;
    if (!(event & SL_PLAYEVENT_HEADATEND))
        return;
    pthread_mutex_lock(&p->lock);
    p->complete = 1;
    uint32_t hwnd = p->hwnd, msg = p->msg, inst = p->instance, ev = p->event;
    pthread_mutex_unlock(&p->lock);
    fprintf(stderr, "zrt: dshow: the song ended\n");
    if (ev)
        shim_EventModify(ev, 3);
    if (hwnd)
        shim_PostMessageW(hwnd, msg, 0, inst);
}

static uint32_t g_renderfile(uint32_t self, uint32_t file, uint32_t list) {
    if (!file)
        return E_POINTER;
    if (!engine)
        return VFW_E_CANNOT_RENDER;
    char path[600];
    uint32_t ms = 0;
    if (!file_for(file, path, sizeof path, &ms))
        return VFW_E_NOT_FOUND;
    struct player *p = P(graph_of(self));
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "zrt: dshow: %s doesn't open\n", path);
        return VFW_E_NOT_FOUND;
    }
    off_t size = lseek(fd, 0, SEEK_END);
    SLDataLocator_AndroidFD loc = {SL_DATALOCATOR_ANDROIDFD, fd, 0, size};
    SLDataFormat_MIME fmt = {SL_DATAFORMAT_MIME, 0, SL_CONTAINERTYPE_UNSPECIFIED};
    SLDataSource src = {&loc, &fmt};
    SLDataLocator_OutputMix out = {SL_DATALOCATOR_OUTPUTMIX, mix};
    SLDataSink sink = {&out, 0};
    const SLInterfaceID ids[] = {SL_IID_PLAY, SL_IID_SEEK, SL_IID_VOLUME};
    const SLboolean req[] = {SL_BOOLEAN_TRUE, SL_BOOLEAN_TRUE, SL_BOOLEAN_TRUE};
    pthread_mutex_lock(&p->lock);
    unload(p);
    p->fd = fd;
    SLresult r = (*engine)->CreateAudioPlayer(engine, &p->obj, &src, &sink, 3, ids, req);
    if (r == SL_RESULT_SUCCESS)
        r = (*p->obj)->Realize(p->obj, SL_BOOLEAN_FALSE);
    if (r == SL_RESULT_SUCCESS)
        r = (*p->obj)->GetInterface(p->obj, SL_IID_PLAY, &p->play);
    if (r == SL_RESULT_SUCCESS)
        r = (*p->obj)->GetInterface(p->obj, SL_IID_SEEK, &p->seek);
    if (r == SL_RESULT_SUCCESS)
        r = (*p->obj)->GetInterface(p->obj, SL_IID_VOLUME, &p->vol);
    if (r == SL_RESULT_SUCCESS) {
        (*p->play)->RegisterCallback(p->play, on_play, p);
        (*p->play)->SetCallbackEventsMask(p->play, SL_PLAYEVENT_HEADATEND);
        set_level(p, 1);
        (*p->play)->SetPlayState(p->play, SL_PLAYSTATE_PAUSED);   /* load it, as a graph's pause does */
        SLmillisecond d = SL_TIME_UNKNOWN;
        (*p->play)->GetDuration(p->play, &d);
        p->ms = d != SL_TIME_UNKNOWN ? d : ms;
    } else {
        fprintf(stderr, "zrt: dshow: %s doesn't play (OpenSL ES %u)\n", path, (unsigned)r);
        unload(p);
    }
    pthread_mutex_unlock(&p->lock);
    if (r != SL_RESULT_SUCCESS)
        return VFW_E_CANNOT_RENDER;
    fprintf(stderr, "zrt: dshow: %s (%u ms)\n", path, p->ms);
    return 0;
}

/* ---- IMediaControl ---- */
static uint32_t set_state(uint32_t self, uint32_t s) {
    struct player *p = P(graph_of(self));
    pthread_mutex_lock(&p->lock);
    if (p->play) {
        if (s == 2 && p->complete)          /* run after the end: from the start, as a graph seeks */
            (*p->seek)->SetPosition(p->seek, 0, SL_SEEKMODE_ACCURATE), p->complete = 0;
        (*p->play)->SetPlayState(p->play, s == 2 ? SL_PLAYSTATE_PLAYING : SL_PLAYSTATE_PAUSED);
    }
    p->state = s;
    pthread_mutex_unlock(&p->lock);
    return 0;
}

static uint32_t c_run(uint32_t self) { return set_state(self, 2); }
static uint32_t c_pause(uint32_t self) { return set_state(self, 1); }
static uint32_t c_stop(uint32_t self) { return set_state(self, 0); }

static uint32_t c_getstate(uint32_t self, uint32_t ms, uint32_t out) {
    if (!out)
        return E_POINTER;
    *U32(out) = P(graph_of(self))->state;
    return 0;
}

static uint32_t c_renderfile(uint32_t self, uint32_t file) { return g_renderfile(self, file, 0); }

/* ---- IMediaSeeking ---- */
#define CAPS 0x3fu   /* seek absolute, forwards, backwards; get current, stop and duration */

static uint32_t s_caps(uint32_t self, uint32_t out) {
    if (!out)
        return E_POINTER;
    *U32(out) = CAPS;
    return 0;
}

static uint32_t s_checkcaps(uint32_t self, uint32_t io) {
    if (!io)
        return E_POINTER;
    uint32_t want = *U32(io), have = want & CAPS;
    *U32(io) = have;
    return have == want ? 0 : have ? S_FALSE : E_FAIL;
}

static uint32_t s_isformat(uint32_t self, uint32_t f) {
    return f && !memcmp(Z_MEM(f), TIME_FORMAT_MEDIA_TIME, 16) ? 0 : S_FALSE;
}

static uint32_t s_getformat(uint32_t self, uint32_t out) {
    if (!out)
        return E_POINTER;
    memcpy(Z_MEM(out), TIME_FORMAT_MEDIA_TIME, 16);
    return 0;
}

static uint32_t s_setformat(uint32_t self, uint32_t f) { return s_isformat(self, f) ? E_INVALIDARG : 0; }

/* the file's length once the player knows it (it reads the file after RenderFile); until
 * then the library's; p is locked */
static void length(struct player *p) {
    SLmillisecond d = SL_TIME_UNKNOWN;
    if (p->play && (*p->play)->GetDuration(p->play, &d) == SL_RESULT_SUCCESS && d != SL_TIME_UNKNOWN)
        p->ms = d;
}

static uint32_t s_duration(uint32_t self, uint32_t out) {
    if (!out)
        return E_POINTER;
    struct player *p = P(graph_of(self));
    pthread_mutex_lock(&p->lock);
    length(p);
    put64(out, (uint64_t)p->ms * 10000);
    pthread_mutex_unlock(&p->lock);
    return 0;
}

static uint64_t position(struct player *p) {     /* 100 ns; p is locked */
    SLmillisecond at = 0;
    length(p);
    set_level(p, 0);
    if (p->play)
        (*p->play)->GetPosition(p->play, &at);
    if (p->complete || (p->ms && at > p->ms))
        at = p->ms;
    return (uint64_t)at * 10000;
}

static uint32_t s_current(uint32_t self, uint32_t out) {
    if (!out)
        return E_POINTER;
    struct player *p = P(graph_of(self));
    pthread_mutex_lock(&p->lock);
    put64(out, position(p));
    pthread_mutex_unlock(&p->lock);
    return 0;
}

/* SetPositions(LONGLONG *current, DWORD flags, LONGLONG *stop, DWORD stop flags): the
 * positioning in flags' low bits: 1 absolute, 2 relative, 3 incremental (from stop) */
static uint32_t s_setpositions(uint32_t self, uint32_t cur, uint32_t flags, uint32_t stop, uint32_t sflags) {
    struct player *p = P(graph_of(self));
    if ((flags & 3) == 0)
        return 0;
    if (!cur)
        return E_POINTER;
    pthread_mutex_lock(&p->lock);
    int64_t t = (int64_t)get64(cur);
    if ((flags & 3) == 2)
        t += (int64_t)position(p);
    if (t < 0)
        t = 0;
    if (p->seek)
        (*p->seek)->SetPosition(p->seek, (SLmillisecond)(t / 10000), SL_SEEKMODE_ACCURATE);
    fprintf(stderr, "zrt: dshow: seek to %lld ms (flags 0x%x)%s\n", (long long)(t / 10000), flags, p->seek ? "" : ", no song");
    p->complete = 0;
    pthread_mutex_unlock(&p->lock);
    return 0;
}

static uint32_t s_positions(uint32_t self, uint32_t cur, uint32_t stop) {
    struct player *p = P(graph_of(self));
    pthread_mutex_lock(&p->lock);
    if (cur)
        put64(cur, position(p));
    if (stop)
        put64(stop, (uint64_t)p->ms * 10000);
    pthread_mutex_unlock(&p->lock);
    return 0;
}

static uint32_t s_available(uint32_t self, uint32_t early, uint32_t late) {
    if (early)
        put64(early, 0);
    if (late)
        put64(late, (uint64_t)P(graph_of(self))->ms * 10000);
    return 0;
}

static uint32_t s_getrate(uint32_t self, uint32_t out) {
    if (!out)
        return E_POINTER;
    put64(out, 0x3ff0000000000000ull);   /* 1.0 */
    return 0;
}

static uint32_t s_zero64(uint32_t self, uint32_t out) {
    if (!out)
        return E_POINTER;
    put64(out, 0);
    return 0;
}

/* ---- IMediaEventEx ---- */
static uint32_t e_handle(uint32_t self, uint32_t out) {
    if (!out)
        return E_POINTER;
    struct player *p = P(graph_of(self));
    pthread_mutex_lock(&p->lock);
    if (!p->event) {
        p->event = shim_CreateEventW(0, 1, 0, 0);
        if (p->complete)
            shim_EventModify(p->event, 3);
    }
    *U32(out) = p->event;
    pthread_mutex_unlock(&p->lock);
    return 0;
}

/* GetEvent(long *code, LONG_PTR *param1, LONG_PTR *param2, long ms): the song's end, once */
static uint32_t e_get(uint32_t self, uint32_t code, uint32_t p1, uint32_t p2, uint32_t ms) {
    if (!code || !p1 || !p2)
        return E_POINTER;
    struct player *p = P(graph_of(self));
    pthread_mutex_lock(&p->lock);
    int done = p->complete == 1;
    if (done)
        p->complete = 2;                     /* read; the position stays at the end */
    if (p->event)
        shim_EventModify(p->event, 2);
    pthread_mutex_unlock(&p->lock);
    if (!done)
        return E_ABORT;
    fprintf(stderr, "zrt: dshow: GetEvent: EC_COMPLETE\n");
    if (getenv("ZDSHOWTRACE"))
        z_call_log(400);
    *U32(code) = EC_COMPLETE, *U32(p1) = 0, *U32(p2) = 0;
    return 0;
}

static uint32_t e_wait(uint32_t self, uint32_t ms, uint32_t code) {
    if (code)
        *U32(code) = 0;
    return E_ABORT;
}

static uint32_t e_notify(uint32_t self, uint32_t hwnd, uint32_t msg, uint32_t instance) {
    struct player *p = P(graph_of(self));
    pthread_mutex_lock(&p->lock);
    p->hwnd = hwnd, p->msg = msg, p->instance = instance;
    pthread_mutex_unlock(&p->lock);
    fprintf(stderr, "zrt: dshow: events to window 0x%x, message 0x%x\n", hwnd, msg);
    return 0;
}

static uint32_t e_getflags(uint32_t self, uint32_t out) {
    if (!out)
        return E_POINTER;
    *U32(out) = 0;
    return 0;
}

/* ---- the renderer: IBaseFilter, IBasicAudio ---- */
static uint32_t f_getstate(uint32_t self, uint32_t ms, uint32_t out) {
    if (!out)
        return E_POINTER;
    *U32(out) = P(graph_of(self))->state;
    return 0;
}

static uint32_t a_putvolume(uint32_t self, uint32_t v) {
    int32_t mb = (int32_t)v;
    if (mb > 0 || mb < -10000)
        return E_INVALIDARG;
    struct player *p = P(graph_of(self));
    pthread_mutex_lock(&p->lock);
    p->volume = mb;
    set_level(p, 0);
    pthread_mutex_unlock(&p->lock);
    return 0;
}

static uint32_t a_getvolume(uint32_t self, uint32_t out) {
    if (!out)
        return E_POINTER;
    *U32(out) = (uint32_t)P(graph_of(self))->volume;
    return 0;
}

static uint32_t a_getbalance(uint32_t self, uint32_t out) {
    if (!out)
        return E_POINTER;
    *U32(out) = 0;
    return 0;
}

/* ---- IEnumFilters: the renderer, then the end ([3] after the interface: the next one) ---- */
static uint32_t n_next(uint32_t self, uint32_t n, uint32_t out, uint32_t got) {
    uint32_t e = base(self), g = O(e)[2], done = 0;
    if (!out)
        return E_POINTER;
    if (n && O(e)[3] == 0) {
        uint32_t f = make(RENDERER, 2, g);
        if (!f)
            return E_OUTOFMEMORY;
        m_addref(iface(g, 0));
        *U32(out) = iface(f, 0);
        O(e)[3] = 1, done = 1;
    }
    if (got)
        *U32(got) = done;
    return done == n ? 0 : S_FALSE;
}

static uint32_t n_skip(uint32_t self, uint32_t n) {
    uint32_t e = base(self);
    if (n && O(e)[3] == 0)
        O(e)[3] = 1, n--;
    return n ? S_FALSE : 0;
}

static uint32_t n_reset(uint32_t self) {
    O(base(self))[3] = 0;
    return 0;
}

/* ---- the methods' addresses ---- */
enum {
    QI, ADDREF, RELEASE, NOTIMPL, OK, G_ENUM, G_FIND, G_RENDER, C_RUN, C_PAUSE, C_STOP, C_STATE, C_RENDER, S_CAPS,
    S_CHECK, S_ISFMT, S_GETFMT, S_SETFMT, S_DUR, S_CUR, S_SETPOS, S_POS, S_AVAIL, S_GETRATE, S_ZERO64, E_HANDLE, E_GET,
    E_WAIT, E_NOTIFY, E_GETFLAGS, F_STATE, A_PUTVOL, A_GETVOL, A_GETBAL, N_NEXT, N_SKIP, N_RESET, NMETHODS
};
#define AT(i) (Z_DSHOW_LO + 16u * (i))
#define E(i, f) {AT(i), (z_fn *)f}

static const struct z_ent tab[] = {
    E(QI, m_qi), E(ADDREF, m_addref), E(RELEASE, m_release), E(NOTIMPL, m_notimpl), E(OK, m_ok),
    E(G_ENUM, g_enumfilters), E(G_FIND, g_findfilter), E(G_RENDER, g_renderfile), E(C_RUN, c_run),
    E(C_PAUSE, c_pause), E(C_STOP, c_stop), E(C_STATE, c_getstate), E(C_RENDER, c_renderfile), E(S_CAPS, s_caps),
    E(S_CHECK, s_checkcaps), E(S_ISFMT, s_isformat), E(S_GETFMT, s_getformat), E(S_SETFMT, s_setformat),
    E(S_DUR, s_duration), E(S_CUR, s_current), E(S_SETPOS, s_setpositions), E(S_POS, s_positions),
    E(S_AVAIL, s_available), E(S_GETRATE, s_getrate), E(S_ZERO64, s_zero64), E(E_HANDLE, e_handle),
    E(E_GET, e_get), E(E_WAIT, e_wait), E(E_NOTIFY, e_notify), E(E_GETFLAGS, e_getflags), E(F_STATE, f_getstate),
    E(A_PUTVOL, a_putvolume), E(A_GETVOL, a_getvolume), E(A_GETBAL, a_getbalance), E(N_NEXT, n_next),
    E(N_SKIP, n_skip), E(N_RESET, n_reset),
};
const struct z_mod z_mod_dshow = {"dshow", Z_DSHOW_LO, AT(NMETHODS), 0, tab, sizeof tab / sizeof tab[0], 0};

/* a vtable of n entries: IUnknown, then E_NOTIMPL but for the {slot, method} pairs given */
static uint32_t vtable(int n, const int (*set)[2], int nset) {
    uint32_t v = z_calloc(4u * (uint32_t)n);
    uint32_t *e = U32(v);
    e[0] = AT(QI), e[1] = AT(ADDREF), e[2] = AT(RELEASE);
    for (int i = 3; i < n; i++)
        e[i] = AT(NOTIMPL);
    for (int i = 0; i < nset; i++)
        e[set[i][0]] = AT(set[i][1]);
    return v;
}
#define VT(n, set) vtable(n, set, sizeof set / sizeof set[0])

static void init(void) {
    engine_init();
    /* IGraphBuilder: AddFilter 3, RemoveFilter 4, EnumFilters 5, FindFilterByName 6,
     * SetDefaultSyncSource 10, RenderFile 13, SetLogFile 15, Abort 16,
     * ShouldOperationContinue 17 */
    static const int gb[][2] = {{3, OK}, {4, OK}, {5, G_ENUM}, {6, G_FIND}, {10, OK}, {13, G_RENDER}, {15, OK},
                                {16, OK}, {17, OK}};
    /* IMediaControl (after IDispatch's 3-6): Run 7, Pause 8, Stop 9, GetState 10,
     * RenderFile 11, StopWhenReady 15 */
    static const int mc[][2] = {{7, C_RUN}, {8, C_PAUSE}, {9, C_STOP}, {10, C_STATE}, {11, C_RENDER}, {15, C_STOP}};
    /* IMediaSeeking: GetCapabilities 3, CheckCapabilities 4, IsFormatSupported 5,
     * QueryPreferredFormat 6, GetTimeFormat 7, IsUsingTimeFormat 8, SetTimeFormat 9,
     * GetDuration 10, GetStopPosition 11, GetCurrentPosition 12, SetPositions 14,
     * GetPositions 15, GetAvailable 16, SetRate 17, GetRate 18, GetPreroll 19 */
    static const int ms[][2] = {{3, S_CAPS}, {4, S_CHECK}, {5, S_ISFMT}, {6, S_GETFMT}, {7, S_GETFMT},
                                {8, S_ISFMT}, {9, S_SETFMT}, {10, S_DUR}, {11, S_DUR}, {12, S_CUR},
                                {14, S_SETPOS}, {15, S_POS}, {16, S_AVAIL}, {17, OK}, {18, S_GETRATE},
                                {19, S_ZERO64}};
    /* IMediaEventEx (after IDispatch's 3-6): GetEventHandle 7, GetEvent 8,
     * WaitForCompletion 9, Cancel/RestoreDefaultHandling 10-11, FreeEventParams 12,
     * SetNotifyWindow 13, SetNotifyFlags 14, GetNotifyFlags 15 */
    static const int me[][2] = {{7, E_HANDLE}, {8, E_GET}, {9, E_WAIT}, {10, OK}, {11, OK}, {12, OK},
                                {13, E_NOTIFY}, {14, OK}, {15, E_GETFLAGS}};
    /* IBaseFilter: Stop 4, Pause 5, Run 6, GetState 7, SetSyncSource 8 (the graph runs it) */
    static const int bf[][2] = {{4, OK}, {5, OK}, {6, OK}, {7, F_STATE}, {8, OK}};
    /* IBasicAudio (after IDispatch's 3-6): put_Volume 7, get_Volume 8, put_Balance 9,
     * get_Balance 10 */
    static const int ba[][2] = {{7, A_PUTVOL}, {8, A_GETVOL}, {9, OK}, {10, A_GETBAL}};
    /* IEnumFilters: Next 3, Skip 4, Reset 5 */
    static const int ef[][2] = {{3, N_NEXT}, {4, N_SKIP}, {5, N_RESET}};
    vts[GRAPH][0] = VT(18, gb), vts[GRAPH][1] = VT(16, mc), vts[GRAPH][2] = VT(20, ms), vts[GRAPH][3] = VT(16, me);
    vts[RENDERER][0] = VT(15, bf), vts[RENDERER][1] = VT(11, ba);
    vts[ENUM][0] = VT(7, ef);
}

/* CoCreateInstance's part for the filter graph (imaging.c's shim_CoCreateInstance asks):
 * 1 when the class is the graph, with *hr its result. */
int z_dshow_create(uint32_t clsid, uint32_t iid, uint32_t ppv, uint32_t *hr) {
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    if (!clsid || memcmp(Z_MEM(clsid), CLSID_FilgraphManager, 16))
        return 0;
    pthread_once(&once, init);
    if (!ppv)
        return *hr = E_POINTER, 1;
    *U32(ppv) = 0;
    struct player *p = calloc(1, sizeof *p);
    uint32_t g = p ? make(GRAPH, 4, 0) : 0;
    if (!g) {
        free(p);
        return *hr = E_OUTOFMEMORY, 1;
    }
    pthread_mutex_init(&p->lock, 0);
    p->fd = -1;
    memcpy(&O(g)[2], &p, sizeof p);
    *hr = m_qi(iface(g, 0), iid, ppv);
    m_release(iface(g, 0));
    return 1;
}
