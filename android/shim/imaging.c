/* The Imaging API (WinCE imaging.dll, CLSID_ImagingFactory) over Android's AImageDecoder.
 *
 * gemstone's texture loader (FUN_0006ce98, given to XuiRenderInitExclusive) decodes the
 * skin's BMP pictures itself and hands the rest (gemskin://images\*.png) to FUN_0006c478,
 * which uses the factory gemstone creates at start (FUN_0006d2a4):
 *   IImagingFactory::CreateImageDecoder (+0x24) on gemstone's IStream over the resource,
 *   IImageDecoder::GetImageInfo (+0x30) for the size and pixel format,
 *   a texture of that size, locked, wrapped by IImagingFactory::CreateBitmapFromBuffer
 *   (+0x20), then (FUN_0006bf38) the bitmap's IImageSink and the decoder's BeginDecode
 *   (+0x14), Decode (+0x18) and EndDecode (+0x1c).
 * The decoder and the sink are both made here, so Decode writes the pixels straight into
 * the bitmap's memory. Pictures are reported as 32bppARGB, so gemstone makes A8R8G8B8
 * textures (D3D format 0x15). Methods nothing here calls return E_NOTIMPL, as do the
 * album-art calls (CreateImageFromFile).
 *
 * The objects' methods are host functions at made-up addresses (z_mod_host, from
 * Z_HOST_LO), which the firmware's indirect calls reach through z_call like any other.
 * AImageDecoder (API 30) is looked up at run time: the build targets API 29. */
#include <dlfcn.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "shim.h"

#define E_NOTIMPL     0x80004001u
#define E_POINTER     0x80004003u
#define E_FAIL        0x80004005u
#define E_OUTOFMEMORY 0x8007000eu

/* PixelFormat values (imaging.h) */
#define PF_16RGB565  0x21006u
#define PF_24RGB     0x21808u
#define PF_32ARGB    0x26200au

static const uint32_t CLSID_ImagingFactory[4] = {0x327abda8, 0x11d3072b, 0x00007b9d, 0x2ef31ef8};

/* ---- AImageDecoder, by dlsym ---- */
static struct {
    int (*create)(const void *, size_t, void **);
    const void *(*header)(const void *);
    int32_t (*width)(const void *), (*height)(const void *);
    int (*alpha)(const void *);
    int (*format)(void *, int32_t);
    int (*unpremul)(void *, _Bool);
    size_t (*stride)(const void *);
    int (*decode)(void *, void *, size_t, size_t);
    void (*del)(void *);
} ad;

static void ad_init(void) {
    void *h = dlopen("libjnigraphics.so", RTLD_NOW);
    if (!h) {
        fprintf(stderr, "zrt: imaging: no libjnigraphics.so (%s)\n", dlerror());
        return;
    }
    ad.create = dlsym(h, "AImageDecoder_createFromBuffer");
    ad.header = dlsym(h, "AImageDecoder_getHeaderInfo");
    ad.width = dlsym(h, "AImageDecoderHeaderInfo_getWidth");
    ad.height = dlsym(h, "AImageDecoderHeaderInfo_getHeight");
    ad.alpha = dlsym(h, "AImageDecoderHeaderInfo_getAlphaFlags");
    ad.format = dlsym(h, "AImageDecoder_setAndroidBitmapFormat");
    ad.unpremul = dlsym(h, "AImageDecoder_setUnpremultipliedRequired");
    ad.stride = dlsym(h, "AImageDecoder_getMinimumStride");
    ad.decode = dlsym(h, "AImageDecoder_decodeImage");
    ad.del = dlsym(h, "AImageDecoder_delete");
    if (!ad.create || !ad.decode || !ad.del)
        fprintf(stderr, "zrt: imaging: AImageDecoder isn't in libjnigraphics.so (Android 11 or later)\n"), ad.create = 0;
}

/* ---- the objects ----
 * Each lives in the region: [0] its vtable, [1] its reference count, [2] its kind, then
 * per kind:
 *   decoder: [3] width, [4] height, [5] alpha, [6] the sink (a bitmap), [8..9] the file
 *            (a host pointer), [10] its size
 *   bitmap:  [3] width, [4] height, [5] stride, [6] pixel format, [7] scan0 */
enum { FACTORY = 1, DECODER, BITMAP };

static uint32_t vt_factory, vt_decoder, vt_bitmap, factory;

static uint32_t *O(uint32_t p) { return U32(p); }
static unsigned char **file_of(uint32_t d) { return (unsigned char **)(void *)&O(d)[8]; }

static uint32_t m_addref(uint32_t self);

static uint32_t m_qi(uint32_t self, uint32_t iid, uint32_t out) {
    if (!out)
        return E_POINTER;
    m_addref(self);
    *U32(out) = self;   /* each object here has one interface in use (the bitmap's IImageSink) */
    return 0;
}

static uint32_t m_addref(uint32_t self) { return __atomic_add_fetch(&O(self)[1], 1, __ATOMIC_RELAXED); }

static uint32_t m_release(uint32_t self) {
    uint32_t n = __atomic_sub_fetch(&O(self)[1], 1, __ATOMIC_RELAXED);
    if (n == 0 && O(self)[2] != FACTORY) {
        if (O(self)[2] == DECODER) {
            free(*file_of(self));
            if (O(self)[6])
                m_release(O(self)[6]);
        }
        z_free(self);
    }
    return n;
}

static uint32_t m_notimpl(void) { return E_NOTIMPL; }
static uint32_t m_ok(void) { return 0; }

/* CreateBitmapFromBuffer(BitmapData *, IBitmapImage **): over memory the caller keeps */
static uint32_t f_bitmap(uint32_t self, uint32_t data, uint32_t out) {
    if (!data || !out)
        return E_POINTER;
    uint32_t b = z_calloc(32);
    if (!b)
        return E_OUTOFMEMORY;
    uint32_t *d = U32(data), *o = O(b);
    o[0] = vt_bitmap, o[1] = 1, o[2] = BITMAP;
    o[3] = d[0], o[4] = d[1], o[5] = d[2], o[6] = d[3], o[7] = d[4];
    *U32(out) = b;
    return 0;
}

static int nlog;

/* CreateImageDecoder(IStream *, DecoderInitFlag, IImageDecoder **): the stream is read
 * whole here (IStream::Read, +0xc, from where it stands) */
static uint32_t f_decoder(uint32_t self, uint32_t stream, uint32_t flags, uint32_t out) {
    if (!stream || !out)
        return E_POINTER;
    *U32(out) = 0;
    if (!ad.create)
        return E_FAIL;
    enum { CHUNK = 0x10000 };
    uint32_t buf = z_alloc(CHUNK + 16), got = buf + CHUNK;
    if (!buf)
        return E_OUTOFMEMORY;
    unsigned char *file = 0;
    size_t size = 0;
    uint32_t read = U32(*U32(stream))[3];
    for (;;) {
        *U32(got) = 0;
        uint32_t hr = z_call(read)(stream, buf, (uint32_t)CHUNK, got);
        uint32_t n = *U32(got);
        if ((int32_t)hr < 0 || n == 0 || n > CHUNK)
            break;
        unsigned char *more = realloc(file, size + n);
        if (!more)
            break;
        file = more;
        memcpy(file + size, Z_MEM(buf), n);
        size += n;
        if (n < CHUNK)
            break;
    }
    z_free(buf);
    void *dec = 0;
    if (!size || ad.create(file, size, &dec) != 0) {
        if (nlog < 16)
            nlog++, fprintf(stderr, "zrt: imaging: %zu bytes that don't decode\n", size);
        free(file);
        return E_FAIL;
    }
    const void *info = ad.header(dec);
    int32_t w = ad.width(info), h = ad.height(info);
    int alpha = ad.alpha(info) != 1;   /* ANDROID_BITMAP_FLAGS_ALPHA_OPAQUE */
    ad.del(dec);
    uint32_t d = z_calloc(48);
    if (!d) {
        free(file);
        return E_OUTOFMEMORY;
    }
    uint32_t *o = O(d);
    o[0] = vt_decoder, o[1] = 1, o[2] = DECODER, o[3] = (uint32_t)w, o[4] = (uint32_t)h, o[5] = (uint32_t)alpha;
    *file_of(d) = file;
    o[10] = (uint32_t)size;
    *U32(out) = d;
    return 0;
}

/* GetImageInfo(ImageInfo *): RawDataFormat, PixelFormat, Width, Height, TileWidth,
 * TileHeight, Xdpi, Ydpi (doubles at 40 and 48), Flags (56) */
static uint32_t d_info(uint32_t self, uint32_t ii) {
    if (!ii)
        return E_POINTER;
    static const uint32_t png[4] = {0xb96b3caf, 0x11d30728, 0x00007b9d, 0x2ef31ef8};
    static const uint32_t jpg[4] = {0xb96b3cae, 0x11d30728, 0x00007b9d, 0x2ef31ef8};
    const unsigned char *f = *file_of(self);
    uint32_t *i = U32(ii);
    memset(i, 0, 64);
    memcpy(i, f[0] == 0xff && f[1] == 0xd8 ? jpg : png, 16);
    i[4] = PF_32ARGB;
    i[5] = O(self)[3], i[6] = O(self)[4], i[7] = O(self)[3], i[8] = O(self)[4];
    double dpi = 96;
    memcpy(&i[10], &dpi, 8);
    memcpy(&i[12], &dpi, 8);
    i[14] = 0x10 | (O(self)[5] ? 2 : 0);   /* ImageFlagsColorSpaceRGB, ImageFlagsHasAlpha */
    return 0;
}

/* BeginDecode(IImageSink *, IPropertySetStorage *): the sink must be a bitmap from here */
static uint32_t d_begin(uint32_t self, uint32_t sink) {
    if (!sink || O(sink)[0] != vt_bitmap)
        return E_NOTIMPL;
    m_addref(sink);
    if (O(self)[6])
        m_release(O(self)[6]);
    O(self)[6] = sink;
    return 0;
}

static uint32_t d_decode(uint32_t self) {
    uint32_t b = O(self)[6];
    if (!b)
        return E_FAIL;
    void *dec = 0;
    if (ad.create(*file_of(self), O(self)[10], &dec) != 0)
        return E_FAIL;
    ad.format(dec, 1);   /* ANDROID_BITMAP_FORMAT_RGBA_8888 */
    if (ad.unpremul)
        ad.unpremul(dec, 1);
    uint32_t w = O(self)[3], h = O(self)[4];
    size_t stride = ad.stride(dec);
    unsigned char *px = malloc(stride * h);
    int r = px ? ad.decode(dec, px, stride, stride * h) : -1;
    ad.del(dec);
    if (r != 0) {
        free(px);
        if (nlog < 16)
            nlog++, fprintf(stderr, "zrt: imaging: a %ux%u picture didn't decode (%d)\n", w, h, r);
        return E_FAIL;
    }
    uint32_t *o = O(b), bw = o[3] < w ? o[3] : w, bh = o[4] < h ? o[4] : h, pf = o[6];
    int32_t pitch = (int32_t)o[5];
    for (uint32_t y = 0; y < bh; y++) {
        const unsigned char *s = px + y * stride;
        unsigned char *d = (unsigned char *)Z_MEM(o[7] + (uint32_t)((int32_t)y * pitch));
        for (uint32_t x = 0; x < bw; x++, s += 4)
            if (pf == PF_32ARGB)
                d[4 * x] = s[2], d[4 * x + 1] = s[1], d[4 * x + 2] = s[0], d[4 * x + 3] = s[3];
            else if (pf == PF_24RGB)
                d[3 * x] = s[2], d[3 * x + 1] = s[1], d[3 * x + 2] = s[0];
            else if (pf == PF_16RGB565) {
                uint16_t v = (uint16_t)((s[0] >> 3) << 11 | (s[1] >> 2) << 5 | s[2] >> 3);
                memcpy(d + 2 * x, &v, 2);
            }
    }
    free(px);
    if (nlog < 16)
        nlog++, fprintf(stderr, "zrt: imaging: a %ux%u picture decoded (%s, format 0x%x)\n", w, h,
                        O(self)[5] ? "alpha" : "opaque", pf);
    return 0;
}

static uint32_t d_end(uint32_t self, uint32_t hr) { return hr; }

/* ---- the methods' addresses ---- */
enum { QI, ADDREF, RELEASE, NOTIMPL, OK, F_BITMAP, F_DECODER, D_INFO, D_BEGIN, D_DECODE, D_END, NMETHODS };
#define AT(i) (Z_HOST_LO + 16u * (i))

static const struct z_ent tab[] = {
    {AT(QI), (z_fn *)m_qi}, {AT(ADDREF), (z_fn *)m_addref}, {AT(RELEASE), (z_fn *)m_release},
    {AT(NOTIMPL), (z_fn *)m_notimpl}, {AT(OK), (z_fn *)m_ok}, {AT(F_BITMAP), (z_fn *)f_bitmap},
    {AT(F_DECODER), (z_fn *)f_decoder}, {AT(D_INFO), (z_fn *)d_info}, {AT(D_BEGIN), (z_fn *)d_begin},
    {AT(D_DECODE), (z_fn *)d_decode}, {AT(D_END), (z_fn *)d_end},
};
const struct z_mod z_mod_host = {"host", Z_HOST_LO, AT(NMETHODS), 0, tab, sizeof tab / sizeof tab[0], 0};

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

static void init(void) {
    ad_init();
    /* IImagingFactory: CreateBitmapFromBuffer 8 (+0x20), CreateImageDecoder 9 (+0x24) */
    static const int fac[][2] = {{8, F_BITMAP}, {9, F_DECODER}};
    /* IImageDecoder: InitDecoder 3, TerminateDecoder 4, BeginDecode 5, Decode 6,
     * EndDecode 7, GetImageInfo 12 (+0x30) */
    static const int dec[][2] = {{3, OK}, {4, OK}, {5, D_BEGIN}, {6, D_DECODE}, {7, D_END}, {12, D_INFO}};
    vt_factory = vtable(20, fac, 2);
    vt_decoder = vtable(20, dec, 6);
    vt_bitmap = vtable(12, 0, 0);
    factory = z_calloc(16);
    O(factory)[0] = vt_factory, O(factory)[1] = 1, O(factory)[2] = FACTORY;
}

int z_dshow_create(uint32_t clsid, uint32_t iid, uint32_t ppv, uint32_t *hr);   /* dshow.c */

/* CoCreateInstance: the Imaging factory, and the DirectShow filter graph (dshow.c). Any
 * other class isn't registered, as on a WinCE device without it: REGDB_E_CLASSNOTREG and
 * no object. The slice's others are gemstone's 3c374a40-... and zmedia_serv's
 * 94297043-... and badec1c7-...; each is logged. */
uint32_t shim_CoCreateInstance(uint32_t clsid, uint32_t outer, uint32_t ctx, uint32_t iid, uint32_t ppv) {
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    uint32_t hr;
    if (z_dshow_create(clsid, iid, ppv, &hr))
        return hr;
    if (clsid && memcmp(U32(clsid), CLSID_ImagingFactory, 16) == 0) {
        pthread_once(&once, init);
        if (!ppv)
            return E_POINTER;
        m_addref(factory);
        *U32(ppv) = factory;
        return 0;
    }
    static int seen;
    if (seen < 8) {
        uint32_t *c = clsid ? U32(clsid) : 0;
        seen++;
        fprintf(stderr, "zrt: CoCreateInstance: class %08x-%04x-%04x-... isn't here\n", c ? c[0] : 0,
                c ? c[1] & 0xffff : 0, c ? c[1] >> 16 : 0);
    }
    if (ppv)
        *U32(ppv) = 0;
    return 0x80040154u;
}
