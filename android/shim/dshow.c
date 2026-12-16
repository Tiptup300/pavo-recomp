/* DirectShow's filter graph (CLSID_FilgraphManager) over Android's OpenSL ES audio player
 * (step 7, music plays) and its media decoder (video).
 *
 * The video player (Media__Playback__DirectShow__BuildGraph) asks the graph for
 * IVideoWindow too (FUN_41a47160), and finds the filter with IBasicVideo and IBasicVideo2
 * (FUN_41a49664) before it reads the picture's size and places it (FUN_41a47a38); a video's
 * sound plays as a song's does, and its pictures go into egl.c's video layer (video()).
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
 * (waveOutSetVolume, wave.c: zam_serv's volume buttons, FUN_4189e544) plus the gain (wave.c,
 * 1028), set again whenever one changes; the device's is checked whenever the position is
 * read, as Now Playing does every second, since it may change in another process. A song
 * (a file with no picture) is decoded here and played through AAudio (sound.c), which can
 * go above full with a limiter; when that can't start, and for a video, whose pictures
 * follow the sound's clock, OpenSL ES's player plays it, at most at full. $ZNOSOUND sends
 * songs to OpenSL's too, for A/B tests.
 *
 * Every object lives in the region: [0] reference count, [1] kind, [2..3] a host pointer
 * (the graph's player; the renderer's and the enumerator's graph is [2]), then its
 * interfaces at 16 + 8 k, each [vtable, the object]. Methods are host functions at
 * made-up addresses from Z_DSHOW_LO, as imaging.c's are. With ZDSHOWTRACE set, the
 * thread that reads the song's end logs its next 400 indirect calls (z_call_log). */
#include <SLES/OpenSLES.h>
#include <SLES/OpenSLES_Android.h>
#include <android/hardware_buffer.h>
#include <android/native_window.h>
#include <errno.h>
#include <fcntl.h>
#include <media/NdkImageReader.h>
#include <media/NdkMediaCodec.h>
#include <media/NdkMediaExtractor.h>
#include <time.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "shim.h"
#include "sound.h"

uint32_t shim_PostMessageW(uint32_t hwnd, uint32_t msg, uint32_t wp, uint32_t lp);
uint32_t shim_CreateEventW(uint32_t sa, uint32_t manual, uint32_t initial, uint32_t name);
uint32_t shim_EventModify(uint32_t h, uint32_t fn);
const char *z_library_song(uint32_t id, uint32_t *ms);
int32_t z_wave_volume(void);
int32_t z_wave_gain(void);
uint32_t *z_video_begin(int *stride);        /* egl.c: the video layer, or the app's buffer */
void z_video_end(int on);
void z_video_off(void);
int z_video_own_ok(void);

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
static const guid IID_IVideoWindow = DSG(0x56a868b4), IID_IBasicVideo = DSG(0x56a868b5);
static const guid IID_IBasicVideo2 = G(0x329bb360, 0xf6ea, 0x11d1, 0x90, 0x38, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x98);
static const guid IID_IKsPropertySet = G(0x31efac30, 0x515c, 0x11d0, 0xa9, 0xaa, 0x00, 0xaa, 0x00, 0x61, 0xbe, 0x93);
static const guid IID_IMediaSeeking = G(0x36b73880, 0xc2c8, 0x11cf, 0x8b, 0x46, 0x00, 0x80, 0x5f, 0x6c, 0xef, 0x60);
static const guid TIME_FORMAT_MEDIA_TIME = G(0x7b785574, 0x8c82, 0x11cf, 0xbc, 0x0c, 0x00, 0xaa, 0x00, 0xac, 0x74, 0xf6);

enum { GRAPH = 1, RENDERER, ENUM };
/* each kind's interfaces, in order (the first also answers IUnknown) */
static const guid *const ifaces[][5] = {
    [GRAPH] = {&IID_IGraphBuilder, &IID_IMediaControl, &IID_IMediaSeeking, &IID_IMediaEventEx, &IID_IVideoWindow},
    [RENDERER] = {&IID_IBaseFilter, &IID_IBasicAudio, &IID_IBasicVideo, &IID_IKsPropertySet},
};
static uint32_t vts[4][5];                   /* each kind's interfaces' vtables */

/* the player behind a graph */
struct player {
    pthread_mutex_t lock;
    SLObjectItf obj;
    SLPlayItf play;
    SLSeekItf seek;
    SLVolumeItf vol;
    struct sound *snd;                       /* a song's own decoding instead (sound.c), or 0 */
    int fd;
    uint32_t ms;                             /* the song's length (ms), 0 until known */
    uint32_t state;                          /* 0 stopped, 1 paused, 2 running */
    uint32_t hwnd, msg, instance, event;     /* SetNotifyWindow, GetEventHandle */
    int complete;                            /* an EC_COMPLETE not yet read */
    int32_t volume;                          /* IBasicAudio's, kept for the next song */
    int32_t level;                           /* the level set on the player */
    uint32_t width, height;                  /* a video's picture, 0 for a song */
    uint32_t window[4], dest[4];             /* IVideoWindow's and IBasicVideo's rectangles */
    /* a video's pictures: its decoder thread (video()), stopped by video_stop */
    AMediaExtractor *vx;
    AMediaCodec *vc;
    pthread_t vt;
    int vrun, vfd;
    int64_t vseek;                           /* a seek for the pictures (us), -1 none */
    int vexact;                              /* the seek shows from its time, not the key frame's */
    AImageReader *vr;                        /* the decoder's pictures, for the app (vp), or 0 */
    struct present *vp;
    uint32_t rotate;                         /* the renderer's property 5: degrees, 0 unset */
    uint32_t owner, drain, visible;          /* IVideoWindow's put_Owner, put_MessageDrain, put_Visible */
    char path[600];                          /* the file loaded, for tell() */
};

/* What plays, for the host app (ZSTATE, Playback.kt): "play|pause|stop PATH", written at
 * each change of a graph's state; the app holds Android's audio focus and a media session
 * by it (1038, 1039). p is locked. */
static void tell(const struct player *p, uint32_t s) {
    const char *f = getenv("ZSTATE");
    if (!f)
        return;
    char line[700];
    int n = snprintf(line, sizeof line, "%s %s\n", s == 2 ? "play" : s == 1 ? "pause" : "stop", p->path);
    int fd = open(f, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0)
        return;
    if (write(fd, line, (size_t)n) < 0)
        fprintf(stderr, "zrt: dshow: %s isn't written\n", f);
    close(fd);
}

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

/* IBasicAudio's level and the device's, and the gain (wave.c): above 0 only through a
 * song's own decoding (sound.c, which adds the gain itself at each block, so a change of
 * Android's volume reaches a song playing out of sight), OpenSL's player stopping at full */
static void set_level(struct player *p, int force) {   /* p is locked */
    int32_t mb = p->volume + z_wave_volume() + (p->snd ? 0 : z_wave_gain());
    if (mb < SL_MILLIBEL_MIN)
        mb = SL_MILLIBEL_MIN;
    if (p->snd && (force || mb != p->level)) {
        sound_gain(p->snd, mb);
        fprintf(stderr, "zrt: dshow: volume %d mB\n", (int)mb);
    } else if (p->vol && (force || mb != p->level)) {
        (*p->vol)->SetVolumeLevel(p->vol, (SLmillibel)(mb < 0 ? mb : 0));
        fprintf(stderr, "zrt: dshow: volume %d mB\n", (int)(mb < 0 ? mb : 0));
    }
    p->level = mb;
}

/* the song's own decoding stopped, with p unlocked: its thread may be waiting for p to tell
 * of the song's end */
static void drop_sound(struct player *p) {
    pthread_mutex_lock(&p->lock);
    struct sound *s = p->snd;
    p->snd = 0;
    pthread_mutex_unlock(&p->lock);
    sound_close(s);
}

static void unload(struct player *p) {       /* the song's player, if any; p is locked */
    if (p->obj)
        (*p->obj)->Destroy(p->obj);
    if (p->fd >= 0)
        close(p->fd);
    p->obj = 0, p->play = 0, p->seek = 0, p->vol = 0, p->fd = -1, p->ms = 0, p->state = 0, p->complete = 0;
    p->width = p->height = 0;
}

static void video_stop(struct player *p);

/* ---- IUnknown ---- */
static uint32_t m_addref(uint32_t self) { return __atomic_add_fetch(&O(base(self))[0], 1, __ATOMIC_RELAXED); }

static uint32_t m_release(uint32_t self) {
    uint32_t o = base(self), n = __atomic_sub_fetch(&O(o)[0], 1, __ATOMIC_RELAXED);
    if (n)
        return n;
    if (O(o)[1] == GRAPH) {
        struct player *p = P(o);
        video_stop(p);
        drop_sound(p);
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
    else if (kind == RENDERER && !memcmp(g, IID_IBasicVideo2, 16))
        k = 2;
    else
        for (int i = 0; i < 5 && kind < ENUM; i++)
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

/* the song's end: EC_COMPLETE, by the graph's event and its window; p is locked, and
 * unlocked here */
static void ended(struct player *p) {
    p->complete = 1;
    uint32_t hwnd = p->hwnd, msg = p->msg, inst = p->instance, ev = p->event;
    pthread_mutex_unlock(&p->lock);
    fprintf(stderr, "zrt: dshow: the song ended\n");
    if (ev)
        shim_EventModify(ev, 3);
    if (hwnd)
        shim_PostMessageW(hwnd, msg, 0, inst);
}

static void on_play(SLPlayItf caller, void *ctx, SLuint32 event) {
    struct player *p = ctx;
    if (!(event & SL_PLAYEVENT_HEADATEND))
        return;
    pthread_mutex_lock(&p->lock);
    ended(p);
}

static void on_sound_end(void *ctx, struct sound *s) {
    struct player *p = ctx;
    pthread_mutex_lock(&p->lock);
    if (p->snd == s)
        ended(p);
    else
        pthread_mutex_unlock(&p->lock);   /* a song already left */
}

/* a video track's picture size (Android's media extractor), 0 by 0 when there is none */
static void picture(int fd, off_t size, uint32_t *w, uint32_t *h) {
    *w = *h = 0;
    AMediaExtractor *x = AMediaExtractor_new();
    if (!x)
        return;
    if (AMediaExtractor_setDataSourceFd(x, fd, 0, size) == AMEDIA_OK)
        for (size_t i = 0; i < AMediaExtractor_getTrackCount(x) && !*w; i++) {
            AMediaFormat *f = AMediaExtractor_getTrackFormat(x, i);
            const char *mime = 0;
            int32_t fw = 0, fh = 0;
            if (AMediaFormat_getString(f, AMEDIAFORMAT_KEY_MIME, &mime) && !strncmp(mime, "video/", 6) &&
                AMediaFormat_getInt32(f, AMEDIAFORMAT_KEY_WIDTH, &fw) && AMediaFormat_getInt32(f, AMEDIAFORMAT_KEY_HEIGHT, &fh))
                *w = (uint32_t)fw, *h = (uint32_t)fh;
            AMediaFormat_delete(f);
        }
    AMediaExtractor_delete(x);
}

/* ---- a video's pictures ----
 * Android's decoder (AMediaCodec, into memory) gives each picture with its time; the thread
 * shows it when the sound's position reaches that time (the sound is the clock), or at
 * once for the first picture after a load or a seek, so a paused video shows where it is.
 * A seek starts the pictures at the key frame at or before the time asked for: Android's
 * player starts a video's sound there too (its seek goes to the picture track's previous key
 * frame and the sound follows; OpenSL ES's accurate mode isn't kept), and pictures from the
 * time asked for waited, frozen, until the sound caught up (seconds, for a test video's
 * 8-10 s between key frames), and the end came that much later than the bar showed.
 * A picture goes into the video layer (egl.c) scaled into IBasicVideo's destination, which
 * the media service gives in the sideways screen's pixels (480 by 272 on the device, the
 * screen's height by its width (gwes.c) here, FUN_41a47a38: the
 * work area's width and height swapped), and turned onto the upright screen by the angle
 * the service sets as the renderer's property 5 (IKsPropertySet, FUN_41a47dec: 270 on the
 * device, 0x10e, unless FUN_41a4c084 says 3). 270 puts the picture's top at the screen's
 * right, as the HUD's video controls (MediaControllerVideo, drawn sideways over the picture)
 * have theirs; 90 at its left.
 *
 * Under the host app (phase 2 of 1047) the decoder writes the pictures straight into
 * buffers the app's compositor layer shows (an AImageReader's, z_present_own): nothing
 * converts or copies them, and the turn and the scaling are the layer's (own_show). Without
 * the app, or when that can't be had, the processor converts each picture into the video
 * layer as before (show). While the app is out of sight (z_screen_off) the pictures are
 * decoded in time with the sound but not shown; a paused video, back in sight, shows where
 * it is (a seek to the sound's time, exact). */
#define SCREEN_W z_screen_w()
#define SCREEN_H z_screen_h()
#define OWN_USAGE (AHARDWAREBUFFER_USAGE_GPU_SAMPLED_IMAGE | AHARDWAREBUFFER_USAGE_COMPOSER_OVERLAY)
#define OWN_IMAGES 6                         /* pictures at the app or on their way at once */

struct yuv { int format, w, h, stride, rows; };   /* the decoder's output: 19 planar, 21 NV12 */

static void nap(long ms) {
    struct timespec t = {0, ms * 1000000L};
    nanosleep(&t, 0);
}

/* Where IBasicVideo's destination lies on the upright layer (the screen at the drawing
 * scale, W by H): r is left, top, right, bottom; the answer whether the picture's top goes
 * to the right (270). */
static int placed(struct player *p, int r[4]) {
    pthread_mutex_lock(&p->lock);
    int dx = (int)p->dest[0], dy = (int)p->dest[1], dw = (int)p->dest[2], dh = (int)p->dest[3];
    int right = p->rotate == 270;
    pthread_mutex_unlock(&p->lock);
    if (dw <= 0 || dh <= 0)
        dx = 0, dy = 0, dw = SCREEN_H, dh = SCREEN_W;
    int W, H;
    z_layer_size(&W, &H);
    int x0 = z_scaled(dx), y0 = z_scaled(dy);
    dw = z_scaled(dx + dw) - x0, dh = z_scaled(dy + dh) - y0, dx = x0, dy = y0;
    if (right)                               /* show(): lx = py, ly = W - 1 - px */
        r[0] = W - dy - dh, r[1] = dx, r[2] = W - dy, r[3] = dx + dw;
    else                                     /* lx = H - 1 - py, ly = px */
        r[0] = dy, r[1] = H - dx - dw, r[2] = dy + dh, r[3] = H - dx;
    return right;
}

/* Android's dataspace for the decoder's colours (its output format): MediaFormat's
 * standards and ranges number as the dataspace's do (BT.709 1, BT.601 2 and 4, BT.2020 6;
 * full 1, limited 2); unsaid (or no format yet), BT.709 from 720 lines up, else BT.601, in
 * video range. */
static int32_t colours(AMediaFormat *m, int h) {
    int32_t standard = 0, range = 0, transfer = 0;
    if (m) {
        AMediaFormat_getInt32(m, AMEDIAFORMAT_KEY_COLOR_STANDARD, &standard);
        AMediaFormat_getInt32(m, AMEDIAFORMAT_KEY_COLOR_RANGE, &range);
        AMediaFormat_getInt32(m, AMEDIAFORMAT_KEY_COLOR_TRANSFER, &transfer);
    }
    if (standard != 1 && standard != 2 && standard != 4 && standard != 6)
        standard = h >= 720 ? 1 : 2;
    if (range != 1)
        range = 2;
    int t = transfer == 1 ? 1 : transfer == 6 ? 7 : transfer == 7 ? 8 : 3;   /* else SMPTE 170M */
    return standard << 16 | t << 22 | range << 27;
}

/* a picture the app gave back (present.c's back): the decoder may write it again once the
 * fence says the compositor has done reading it */
static void own_back(void *tag, int fence) {
    if (tag)
        AImage_deleteAsync(tag, fence);
    else if (fence >= 0)
        close(fence);
}

/* The picture just rendered to the image reader, to the app (phase 2). */
static void own_show(struct player *p, int32_t space) {
    AImage *img = 0;
    int fence = -1, waited = 0;
    for (;;) {
        media_status_t r = AImageReader_acquireLatestImageAsync(p->vr, &img, &fence);
        if (r == AMEDIA_OK)
            break;
        if (r == AMEDIA_IMGREADER_MAX_IMAGES_ACQUIRED) {   /* all at the app: one back first */
            if (!z_present_poll(p->vp, 20))
                return;
            if ((waited += 20) >= 250)
                z_present_reclaim(p->vp), waited = 0;
            continue;
        }
        if (r != AMEDIA_IMGREADER_NO_BUFFER_AVAILABLE || ++waited > 200) {
            fprintf(stderr, "zrt: dshow: no picture from the decoder's image reader (%d)\n", (int)r);
            return;
        }
        nap(1);                              /* the decoder queues it a moment after the release */
    }
    AHardwareBuffer *hb = 0;
    AImageCropRect crop = {0, 0, 0, 0};
    int32_t w = 0, h = 0;
    AImage_getHardwareBuffer(img, &hb);
    AImage_getWidth(img, &w), AImage_getHeight(img, &h);
    if (AImage_getCropRect(img, &crop) != AMEDIA_OK || crop.right <= crop.left || crop.bottom <= crop.top)
        crop = (AImageCropRect){0, 0, w, h};
    int32_t g[10] = {crop.left, crop.top, crop.right, crop.bottom};
    g[8] = placed(p, g + 4) ? ANATIVEWINDOW_TRANSFORM_ROTATE_90 : ANATIVEWINDOW_TRANSFORM_ROTATE_270;
    g[9] = space;
    if (!hb || !z_present_put(p->vp, hb, fence, g, img)) {
        if (!hb && fence >= 0)
            close(fence);
        AImage_delete(img);
    }
}

static void show(struct player *p, const uint8_t *b, const struct yuv *f) {
    pthread_mutex_lock(&p->lock);
    int dx = (int)p->dest[0], dy = (int)p->dest[1], dw = (int)p->dest[2], dh = (int)p->dest[3];
    int right = p->rotate == 270;
    pthread_mutex_unlock(&p->lock);
    if (dw <= 0 || dh <= 0)
        dx = 0, dy = 0, dw = SCREEN_H, dh = SCREEN_W;
    int W, H;                                /* the layer: the screen at the drawing scale */
    z_layer_size(&W, &H);
    int x0 = z_scaled(dx), y0d = z_scaled(dy);
    dw = z_scaled(dx + dw) - x0, dh = z_scaled(dy + dh) - y0d, dx = x0, dy = y0d;
    const uint8_t *y0 = b, *u0 = b + (size_t)f->stride * f->rows;
    const uint8_t *v0 = u0 + (size_t)(f->stride / 2) * (f->rows / 2);
    int stride;                              /* the picture's rows, in pixels */
    uint32_t *out = z_video_begin(&stride);
    for (int py = 0; py < H; py++)
        for (int px = 0; px < W; px++) {
            int lx = right ? py : H - 1 - py, ly = right ? W - 1 - px : px;   /* sideways */
            uint32_t c = 0xff000000u;
            if (lx >= dx && lx < dx + dw && ly >= dy && ly < dy + dh) {
                int sx = (lx - dx) * f->w / dw, sy = (ly - dy) * f->h / dh;
                int Y = y0[(size_t)sy * f->stride + sx], U, V;
                if (f->format == 21) {
                    const uint8_t *uv = u0 + (size_t)(sy / 2) * f->stride + (sx & ~1);
                    U = uv[0], V = uv[1];
                } else {
                    size_t at = (size_t)(sy / 2) * (f->stride / 2) + sx / 2;
                    U = u0[at], V = v0[at];
                }
                int C = 298 * (Y - 16), D = U - 128, E = V - 128;   /* BT.601, video range */
                int r = (C + 409 * E + 128) >> 8, g = (C - 100 * D - 208 * E + 128) >> 8, bl = (C + 516 * D + 128) >> 8;
                r = r < 0 ? 0 : r > 255 ? 255 : r, g = g < 0 ? 0 : g > 255 ? 255 : g;
                bl = bl < 0 ? 0 : bl > 255 ? 255 : bl;
                c |= (uint32_t)r | (uint32_t)g << 8 | (uint32_t)bl << 16;
            }
            out[(size_t)py * stride + px] = c;
        }
    z_video_end(1);
}

static void *video(void *arg) {
    struct player *p = arg;
    AMediaExtractor *x = p->vx;
    AMediaCodec *c = p->vc;
    struct yuv f = {19, (int)p->width, (int)p->height, (int)p->width, (int)p->height};
    int32_t space = colours(0, (int)p->height);
    int64_t from = 0;                        /* the time to show from (a seek's) */
    int first = 1, in_done = 0, shown = 0, dark = 0;
    for (;;) {
        int dark_now = z_screen_off();
        pthread_mutex_lock(&p->lock);
        if (dark && !dark_now && p->state != 2 && p->play && p->vseek < 0) {   /* back in sight, paused */
            SLmillisecond at = 0;
            (*p->play)->GetPosition(p->play, &at);
            p->vseek = (int64_t)at * 1000, p->vexact = 1;
        }
        dark = dark_now;
        int run = p->vrun, exact = p->vexact;
        int64_t seek = p->vseek;
        p->vseek = -1, p->vexact = 0;
        pthread_mutex_unlock(&p->lock);
        if (!run)
            break;
        if (seek >= 0) {   /* from the key frame before, where Android's player starts the sound */
            AMediaExtractor_seekTo(x, seek, AMEDIAEXTRACTOR_SEEK_PREVIOUS_SYNC);
            AMediaCodec_flush(c);
            int64_t key = AMediaExtractor_getSampleTime(x);
            from = key >= 0 && !exact ? key : seek, first = 1, in_done = 0;
        }
        if (p->vp && !z_present_poll(p->vp, 0)) {   /* the pictures the app gave back */
            z_present_close(p->vp), p->vp = 0;
            fprintf(stderr, "zrt: dshow: the app's end of the pictures closed, so they go unseen\n");
        }
        if (!in_done) {
            ssize_t i = AMediaCodec_dequeueInputBuffer(c, 2000);
            if (i >= 0) {
                size_t cap;
                uint8_t *buf = AMediaCodec_getInputBuffer(c, (size_t)i, &cap);
                ssize_t n = buf ? AMediaExtractor_readSampleData(x, buf, cap) : -1;
                if (n < 0) {
                    AMediaCodec_queueInputBuffer(c, (size_t)i, 0, 0, 0, AMEDIACODEC_BUFFER_FLAG_END_OF_STREAM);
                    in_done = 1;
                } else {
                    AMediaCodec_queueInputBuffer(c, (size_t)i, 0, (size_t)n, (uint64_t)AMediaExtractor_getSampleTime(x), 0);
                    AMediaExtractor_advance(x);
                }
            }
        }
        AMediaCodecBufferInfo info;
        ssize_t o = AMediaCodec_dequeueOutputBuffer(c, &info, 5000);
        if (o == AMEDIACODEC_INFO_OUTPUT_FORMAT_CHANGED) {
            AMediaFormat *m = AMediaCodec_getOutputFormat(c);
            int32_t v;
            if (AMediaFormat_getInt32(m, AMEDIAFORMAT_KEY_COLOR_FORMAT, &v))
                f.format = v;
            if (AMediaFormat_getInt32(m, AMEDIAFORMAT_KEY_WIDTH, &v))
                f.w = v;
            if (AMediaFormat_getInt32(m, AMEDIAFORMAT_KEY_HEIGHT, &v))
                f.h = v;
            f.stride = AMediaFormat_getInt32(m, "stride", &v) && v >= f.w ? v : f.w;
            f.rows = AMediaFormat_getInt32(m, "slice-height", &v) && v >= f.h ? v : f.h;
            space = colours(m, f.h);
            fprintf(stderr, "zrt: dshow: pictures %dx%d, color format %d, stride %d, %d rows, dataspace 0x%x%s\n", f.w,
                    f.h, f.format, f.stride, f.rows, (unsigned)space, p->vr ? ", straight to the app" : "");
            AMediaFormat_delete(m);
            continue;
        }
        if (o < 0)
            continue;
        /* into an image reader the decoder may give no size; the processor's way needs one */
        if (info.flags & AMEDIACODEC_BUFFER_FLAG_END_OF_STREAM || info.presentationTimeUs < from ||
            (!info.size && !p->vr)) {
            AMediaCodec_releaseOutputBuffer(c, (size_t)o, 0);
            continue;
        }
        /* wait for the sound to reach the picture's time, unless it's the first */
        int stale = 0, waited = 0;
        while (!first) {
            pthread_mutex_lock(&p->lock);
            SLmillisecond at = 0;
            int running = p->state == 2 && p->play, done = p->complete;
            if (p->play)
                (*p->play)->GetPosition(p->play, &at);
            stale = !p->vrun || p->vseek >= 0;
            pthread_mutex_unlock(&p->lock);
            if (stale || done || (running && (int64_t)at * 1000 >= info.presentationTimeUs))
                break;
            if (running && (waited += 4) % 1000 == 0)   /* a picture held back a second while playing */
                fprintf(stderr, "zrt: dshow: the picture at %lld ms waits for the sound, at %u ms\n",
                        (long long)(info.presentationTimeUs / 1000), (unsigned)at);
            nap(running ? 4 : 20);
        }
        int render = 0;
        if (!stale) {
            dark = z_screen_off();
            if (p->vr)                       /* the decoder's buffer itself goes on (own_show) */
                render = !dark && p->vp;
            else if (!dark) {
                size_t size;
                uint8_t *b = AMediaCodec_getOutputBuffer(c, (size_t)o, &size);
                if (b && (size_t)f.stride * f.rows * 3 / 2 <= size + info.offset)
                    show(p, b + info.offset, &f);
            }
            if (!shown++)
                fprintf(stderr, "zrt: dshow: the first picture, at %lld ms%s\n", (long long)(info.presentationTimeUs / 1000),
                        dark ? " (out of sight: not shown)" : "");
            first = 0;
        }
        AMediaCodec_releaseOutputBuffer(c, (size_t)o, render);
        if (render)
            own_show(p, space);
    }
    return 0;
}

/* The video's decoder and its thread, for a file with a picture (p isn't locked). Under the
 * app it decodes into an image reader whose buffers go to the app's video layer (phase 2);
 * else, or when that fails, into memory for the processor's conversion. */
static void video_start(struct player *p, const char *path) {
    int fd = open(path, O_RDONLY);
    AMediaExtractor *x = fd >= 0 ? AMediaExtractor_new() : 0;
    AMediaCodec *c = 0;
    AImageReader *r = 0;
    struct present *own = 0;
    if (x && AMediaExtractor_setDataSourceFd(x, fd, 0, lseek(fd, 0, SEEK_END)) == AMEDIA_OK)
        for (size_t i = 0; i < AMediaExtractor_getTrackCount(x) && !c; i++) {
            AMediaFormat *f = AMediaExtractor_getTrackFormat(x, i);
            const char *mime = 0;
            int32_t w = 0, h = 0;
            if (AMediaFormat_getString(f, AMEDIAFORMAT_KEY_MIME, &mime) && !strncmp(mime, "video/", 6)) {
                c = AMediaCodec_createDecoderByType(mime);
                ANativeWindow *win = 0;
                int W, H;
                z_layer_size(&W, &H);
                if (c && AMediaFormat_getInt32(f, AMEDIAFORMAT_KEY_WIDTH, &w) &&
                    AMediaFormat_getInt32(f, AMEDIAFORMAT_KEY_HEIGHT, &h) && w > 0 && h > 0 && z_video_own_ok() &&
                    AImageReader_newWithUsage(w, h, AIMAGE_FORMAT_PRIVATE, OWN_USAGE, OWN_IMAGES, &r) == AMEDIA_OK &&
                    AImageReader_getWindow(r, &win) == AMEDIA_OK && !(own = z_present_own(Z_VIDEO, W, H, own_back)))
                    win = 0;
                if (c && win && (AMediaCodec_configure(c, f, win, 0, 0) != AMEDIA_OK || AMediaCodec_start(c) != AMEDIA_OK)) {
                    fprintf(stderr, "zrt: dshow: the decoder doesn't write to an image reader, so the processor converts\n");
                    AMediaCodec_delete(c);
                    c = AMediaCodec_createDecoderByType(mime);
                    win = 0;
                }
                if (!win) {
                    z_present_close(own), own = 0;
                    if (r)
                        AImageReader_delete(r), r = 0;
                }
                if (c && !win && (AMediaCodec_configure(c, f, 0, 0, 0) != AMEDIA_OK || AMediaCodec_start(c) != AMEDIA_OK)) {
                    fprintf(stderr, "zrt: dshow: no decoder starts for %s\n", mime);
                    AMediaCodec_delete(c), c = 0;
                }
                if (c)
                    AMediaExtractor_selectTrack(x, i);
            }
            AMediaFormat_delete(f);
        }
    if (!c) {
        z_present_close(own);
        if (r)
            AImageReader_delete(r);
        if (x)
            AMediaExtractor_delete(x);
        if (fd >= 0)
            close(fd);
        return;
    }
    pthread_mutex_lock(&p->lock);
    p->vx = x, p->vc = c, p->vfd = fd, p->vrun = 1, p->vseek = -1, p->vexact = 0, p->vr = r, p->vp = own;
    pthread_mutex_unlock(&p->lock);
    if (pthread_create(&p->vt, 0, video, p)) {
        p->vrun = 0;
        AMediaCodec_delete(c), AMediaExtractor_delete(x), close(fd);
        z_present_close(own);
        if (r)
            AImageReader_delete(r);
        p->vc = 0, p->vx = 0, p->vr = 0, p->vp = 0;
    }
}

static void video_stop(struct player *p) {   /* p isn't locked */
    pthread_mutex_lock(&p->lock);
    int had = p->vc != 0;
    p->vrun = 0;
    pthread_mutex_unlock(&p->lock);
    if (!had)
        return;
    pthread_join(p->vt, 0);
    AMediaCodec_stop(p->vc);
    AMediaCodec_delete(p->vc);
    AMediaExtractor_delete(p->vx);
    close(p->vfd);
    if (p->vp && !z_present_hide(p->vp))
        fprintf(stderr, "zrt: dshow: the app's end of the pictures is gone\n");
    z_present_close(p->vp);                  /* the pictures still at the app go back to the reader */
    if (p->vr)
        AImageReader_delete(p->vr);
    p->vc = 0, p->vx = 0, p->vr = 0, p->vp = 0;
    z_video_off();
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
    video_stop(p);
    drop_sound(p);
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "zrt: dshow: %s doesn't open (errno %d)\n", path, errno);
        return VFW_E_NOT_FOUND;
    }
    off_t size = lseek(fd, 0, SEEK_END);
    uint32_t w, h;
    picture(fd, size, &w, &h);
    SLDataLocator_AndroidFD loc = {SL_DATALOCATOR_ANDROIDFD, fd, 0, size};
    SLDataFormat_MIME fmt = {SL_DATAFORMAT_MIME, 0, SL_CONTAINERTYPE_UNSPECIFIED};
    SLDataSource src = {&loc, &fmt};
    SLDataLocator_OutputMix out = {SL_DATALOCATOR_OUTPUTMIX, mix};
    SLDataSink sink = {&out, 0};
    const SLInterfaceID ids[] = {SL_IID_PLAY, SL_IID_SEEK, SL_IID_VOLUME};
    const SLboolean req[] = {SL_BOOLEAN_TRUE, SL_BOOLEAN_TRUE, SL_BOOLEAN_TRUE};
    pthread_mutex_lock(&p->lock);
    unload(p);
    p->fd = fd, p->width = w, p->height = h;
    snprintf(p->path, sizeof p->path, "%s", path);
    if (!w && !getenv("ZNOSOUND") && (p->snd = sound_open(fd, size, on_sound_end, p))) {   /* a song: its own decoding */
        set_level(p, 1);
        p->ms = sound_length(p->snd) ? sound_length(p->snd) : ms;
        pthread_mutex_unlock(&p->lock);
        fprintf(stderr, "zrt: dshow: %s (%u ms, decoded here)\n", path, p->ms);
        return 0;
    }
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
    if (p->width)
        video_start(p, path);
    if (p->width)
        fprintf(stderr, "zrt: dshow: %s (%u ms, a %ux%u picture)\n", path, p->ms, p->width, p->height);
    else
        fprintf(stderr, "zrt: dshow: %s (%u ms)\n", path, p->ms);
    return 0;
}

/* ---- IMediaControl ---- */
static uint32_t set_state(uint32_t self, uint32_t s) {
    struct player *p = P(graph_of(self));
    pthread_mutex_lock(&p->lock);
    if (p->snd) {
        if (s == 2 && p->complete)
            sound_seek(p->snd, 0), p->complete = 0;
        sound_run(p->snd, s == 2);
    } else if (p->play) {
        if (s == 2 && p->complete)          /* run after the end: from the start, as a graph seeks */
            (*p->seek)->SetPosition(p->seek, 0, SL_SEEKMODE_ACCURATE), p->complete = 0, p->vseek = 0;
        (*p->play)->SetPlayState(p->play, s == 2 ? SL_PLAYSTATE_PLAYING : SL_PLAYSTATE_PAUSED);
    }
    int was = (int)p->state;
    p->state = s;
    if ((int)s != was)
        tell(p, s);
    pthread_mutex_unlock(&p->lock);
    if ((int)s != was)
        fprintf(stderr, "zrt: dshow: %s\n", s == 2 ? "run" : s == 1 ? "pause" : "stop");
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
    if (p->snd && sound_length(p->snd))
        p->ms = sound_length(p->snd);
    else if (p->play && (*p->play)->GetDuration(p->play, &d) == SL_RESULT_SUCCESS && d != SL_TIME_UNKNOWN)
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
    if (p->snd)
        at = sound_position(p->snd);
    else if (p->play)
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
    if (p->snd)
        sound_seek(p->snd, (uint32_t)(t / 10000));
    else if (p->seek)
        (*p->seek)->SetPosition(p->seek, (SLmillisecond)(t / 10000), SL_SEEKMODE_ACCURATE);
    if (p->vc)
        p->vseek = t / 10;
    fprintf(stderr, "zrt: dshow: seek to %lld ms (flags 0x%x)%s\n", (long long)(t / 10000), flags,
            p->seek || p->snd ? "" : ", no song");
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

/* ---- IVideoWindow (the graph's) and IBasicVideo(2) (the renderer's): the picture's place
 * on the screen, kept; the size the file's ---- */
static uint32_t m_zero(uint32_t self, uint32_t out) {   /* a getter of a long: 0 */
    if (!out)
        return E_POINTER;
    *U32(out) = 0;
    return 0;
}

static uint32_t rect_set(uint32_t self, uint32_t *r, const char *what, uint32_t x, uint32_t y, uint32_t w, uint32_t h) {
    struct player *p = P(graph_of(self));
    pthread_mutex_lock(&p->lock);
    r[0] = x, r[1] = y, r[2] = w, r[3] = h;
    pthread_mutex_unlock(&p->lock);
    fprintf(stderr, "zrt: dshow: %s %d,%d %dx%d\n", what, (int)x, (int)y, (int)w, (int)h);
    return 0;
}

static uint32_t rect_get(const uint32_t *r, uint32_t x, uint32_t y, uint32_t w, uint32_t h) {
    if (!x || !y || !w || !h)
        return E_POINTER;
    *U32(x) = r[0], *U32(y) = r[1], *U32(w) = r[2], *U32(h) = r[3];
    return 0;
}

static uint32_t w_setpos(uint32_t self, uint32_t x, uint32_t y, uint32_t w, uint32_t h) {
    return rect_set(self, P(graph_of(self))->window, "video window at", x, y, w, h);
}
static uint32_t w_getpos(uint32_t self, uint32_t x, uint32_t y, uint32_t w, uint32_t h) {
    return rect_get(P(graph_of(self))->window, x, y, w, h);
}
static uint32_t v_setdest(uint32_t self, uint32_t x, uint32_t y, uint32_t w, uint32_t h) {
    return rect_set(self, P(graph_of(self))->dest, "video picture at", x, y, w, h);
}
static uint32_t v_getdest(uint32_t self, uint32_t x, uint32_t y, uint32_t w, uint32_t h) {
    return rect_get(P(graph_of(self))->dest, x, y, w, h);
}

static uint32_t v_width(uint32_t self, uint32_t out) {
    if (!out)
        return E_POINTER;
    *U32(out) = P(graph_of(self))->width;
    return 0;
}
static uint32_t v_height(uint32_t self, uint32_t out) {
    if (!out)
        return E_POINTER;
    *U32(out) = P(graph_of(self))->height;
    return 0;
}

/* GetVideoSize and GetPreferredAspectRatio (the picture's own: square pixels) */
static uint32_t v_size(uint32_t self, uint32_t w, uint32_t h) {
    if (!w || !h)
        return E_POINTER;
    struct player *p = P(graph_of(self));
    *U32(w) = p->width, *U32(h) = p->height;
    return p->width ? 0 : E_FAIL;
}

static uint32_t v_getsource(uint32_t self, uint32_t x, uint32_t y, uint32_t w, uint32_t h) {
    struct player *p = P(graph_of(self));
    uint32_t r[4] = {0, 0, p->width, p->height};
    return rect_get(r, x, y, w, h);
}

/* put_Visible 19, put_Owner 29, put_MessageDrain 31: kept, for the touches on a picture */
static uint32_t w_put(uint32_t self, uint32_t *at, const char *what, uint32_t v) {
    struct player *p = P(graph_of(self));
    pthread_mutex_lock(&p->lock);
    *at = v;
    pthread_mutex_unlock(&p->lock);
    fprintf(stderr, "zrt: dshow: video window %s 0x%x\n", what, v);
    return 0;
}
static uint32_t w_visible(uint32_t self, uint32_t v) { return w_put(self, &P(graph_of(self))->visible, "visible", v); }
static uint32_t w_owner(uint32_t self, uint32_t v) { return w_put(self, &P(graph_of(self))->owner, "owner", v); }
static uint32_t w_drain(uint32_t self, uint32_t v) { return w_put(self, &P(graph_of(self))->drain, "message drain", v); }

/* ---- IKsPropertySet (the renderer's): Set(set, id, instance, its size, data, its size) of
 * the video renderer's set (zmedia_serv's 41a15af8); id 5 is the picture's turn ---- */
static uint32_t k_set(uint32_t self, uint32_t set, uint32_t id, uint32_t inst, uint32_t ninst, uint32_t data, uint32_t n) {
    if (!set || !data)
        return E_POINTER;
    const uint8_t *g = Z_MEM(set);
    uint32_t v = n >= 4 ? *U32(data) : n ? *(const uint8_t *)Z_MEM(data) : 0;
    struct player *p = P(graph_of(self));
    if (id == 5) {
        pthread_mutex_lock(&p->lock);
        p->rotate = v;
        pthread_mutex_unlock(&p->lock);
    }
    fprintf(stderr, "zrt: dshow: renderer property %02x%02x%02x%02x %u = %u (%u bytes)\n", g[3], g[2], g[1], g[0], id, v, n);
    return 0;
}

static uint32_t k_supported(uint32_t self, uint32_t set, uint32_t id, uint32_t out) {
    if (!out)
        return E_POINTER;
    *U32(out) = 2;                           /* KSPROPERTY_SUPPORT_SET */
    return 0;
}

/* ---- IEnumFilters: the renderer, then the end ([3] after the interface: the next one) ---- */
static uint32_t n_next(uint32_t self, uint32_t n, uint32_t out, uint32_t got) {
    uint32_t e = base(self), g = O(e)[2], done = 0;
    if (!out)
        return E_POINTER;
    if (n && O(e)[3] == 0) {
        uint32_t f = make(RENDERER, 4, g);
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
    E_WAIT, E_NOTIFY, E_GETFLAGS, F_STATE, A_PUTVOL, A_GETVOL, A_GETBAL, N_NEXT, N_SKIP, N_RESET, ZERO, W_SETPOS,
    W_GETPOS, V_SETDEST, V_GETDEST, V_WIDTH, V_HEIGHT, V_SIZE, V_GETSRC, W_VISIBLE, W_OWNER, W_DRAIN, K_SET,
    K_SUPPORTED, NMETHODS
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
    E(N_SKIP, n_skip), E(N_RESET, n_reset), E(ZERO, m_zero), E(W_SETPOS, w_setpos), E(W_GETPOS, w_getpos),
    E(V_SETDEST, v_setdest), E(V_GETDEST, v_getdest), E(V_WIDTH, v_width), E(V_HEIGHT, v_height), E(V_SIZE, v_size),
    E(V_GETSRC, v_getsource), E(W_VISIBLE, w_visible), E(W_OWNER, w_owner), E(W_DRAIN, w_drain), E(K_SET, k_set),
    E(K_SUPPORTED, k_supported),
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
    /* IVideoWindow (after IDispatch's 3-6): the setters 7-31 odd, the getters even (0 here)
     * up to get_MessageDrain 32; get_BorderColor 33, put_BorderColor 34,
     * get_FullScreenMode 35, put_FullScreenMode 36, SetWindowForeground 37,
     * NotifyOwnerMessage 38, SetWindowPosition 39, GetWindowPosition 40, GetMinIdealImageSize
     * 41, GetMaxIdealImageSize 42, GetRestorePosition 43, HideCursor 44, IsCursorHidden 45 */
    int vw[40][2], nvw = 0;
    for (int i = 7; i <= 31; i++)
        vw[nvw][0] = i, vw[nvw++][1] = i == 19 ? W_VISIBLE : i == 29 ? W_OWNER : i == 31 ? W_DRAIN : i & 1 ? OK : ZERO;
    static const int vw_rest[][2] = {{32, ZERO}, {33, ZERO}, {34, OK}, {35, ZERO}, {36, OK}, {37, OK}, {38, OK},
                                     {39, W_SETPOS}, {40, W_GETPOS}, {43, W_GETPOS}, {44, OK}, {45, ZERO}};
    for (unsigned i = 0; i < sizeof vw_rest / sizeof *vw_rest; i++)
        vw[nvw][0] = vw_rest[i][0], vw[nvw++][1] = vw_rest[i][1];
    /* IBasicVideo (after IDispatch's 3-6): get_AvgTimePerFrame 7 (a double), get_BitRate 8,
     * get_BitErrorRate 9, get_VideoWidth 10, get_VideoHeight 11, then the source's and the
     * destination's left, width, top and height, put and get, 12-27; SetSourcePosition 28,
     * GetSourcePosition 29, SetDefaultSourcePosition 30, SetDestinationPosition 31,
     * GetDestinationPosition 32, SetDefaultDestinationPosition 33, GetVideoSize 34,
     * GetVideoPaletteEntries 35, GetCurrentImage 36, IsUsingDefaultSource 37,
     * IsUsingDefaultDestination 38; IBasicVideo2's GetPreferredAspectRatio 39 */
    int bv[40][2], nbv = 0;
    for (int i = 12; i <= 27; i++)
        bv[nbv][0] = i, bv[nbv++][1] = i & 1 ? ZERO : OK;
    static const int bv_rest[][2] = {{7, S_ZERO64}, {8, ZERO}, {9, ZERO}, {10, V_WIDTH}, {11, V_HEIGHT}, {28, OK},
                                     {29, V_GETSRC}, {30, OK}, {31, V_SETDEST}, {32, V_GETDEST}, {33, OK},
                                     {34, V_SIZE}, {37, OK}, {38, OK}, {39, V_SIZE}};
    for (unsigned i = 0; i < sizeof bv_rest / sizeof *bv_rest; i++)
        bv[nbv][0] = bv_rest[i][0], bv[nbv++][1] = bv_rest[i][1];
    /* IKsPropertySet: Set 3, Get 4, QuerySupported 5 */
    static const int ks[][2] = {{3, K_SET}, {5, K_SUPPORTED}};
    /* IEnumFilters: Next 3, Skip 4, Reset 5 */
    static const int ef[][2] = {{3, N_NEXT}, {4, N_SKIP}, {5, N_RESET}};
    vts[GRAPH][0] = VT(18, gb), vts[GRAPH][1] = VT(16, mc), vts[GRAPH][2] = VT(20, ms), vts[GRAPH][3] = VT(16, me);
    vts[GRAPH][4] = vtable(46, (const int (*)[2])vw, nvw);
    vts[RENDERER][0] = VT(15, bf), vts[RENDERER][1] = VT(11, ba), vts[RENDERER][2] = vtable(40, (const int (*)[2])bv, nbv);
    vts[RENDERER][3] = VT(6, ks);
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
    uint32_t g = p ? make(GRAPH, 5, 0) : 0;
    if (!g) {
        free(p);
        return *hr = E_OUTOFMEMORY, 1;
    }
    pthread_mutex_init(&p->lock, 0);
    p->fd = -1, p->vseek = -1;
    memcpy(&O(g)[2], &p, sizeof p);
    *hr = m_qi(iface(g, 0), iid, ppv);
    m_release(iface(g, 0));
    return 1;
}
