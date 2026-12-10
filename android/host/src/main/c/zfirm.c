/* zfirm: the firmware's files, made on the phone from the owner's own firmware (1072).
 *
 * The APK carries no part of the firmware. At first run the app asks for the Zune HD 4.5
 * firmware cabinet (PavoBaseline.cab) and runs this, shipped as lib/arm64-v8a/libzfirm.so:
 *
 *     libzfirm.so CAB RECIPE OUT
 *
 * RECIPE (tools/recipe.py, in the APK's assets) says what to make and how each result must
 * check out:
 *     cab SHA1                     the cabinet itself
 *     module NAME                  the modules of image.bin, in image.txt's order
 *     fill VA VALUE                an import slot and what goes in it (tools/zlink.py)
 *     image SHA1 SIZE              the image.bin that comes out
 *     file NAME SHA1 SIZE          a file for OUT/Windows
 *     bytes OUT MODULE RVA SIZE SHA1   a module's bytes as loaded, to OUT/OUT (the start-up
 *                                  bar's bitmap, for the app's loading screen)
 *
 * The same steps as the PC's tools, in C:
 *   - the cabinet's one folder, LZX with a 64K window (type 0x1003), to NK.bin and EXT.bin;
 *   - each B000FF image's records (tools/b000ff.py), its ECEC marker, ROMHDR, module and
 *     file tables (tools/romfs.py);
 *   - every file and the modules' sections, through Windows CE's LZX for ROM data: blocks of
 *     up to 4K, each a stream of its own with a 16-byte header (tools/extract.py, as
 *     third_party/wince-decompr's CEDecompressROM does it, MIT);
 *   - the modules rebuilt as PE files (tools/mkpe.py) and laid out as the loader maps them,
 *     the import slots filled (tools/zlink.py image_blocks).
 * One LZX decoder serves the cabinet and the ROM. Progress goes to stdout, a line a step;
 * the exit status is 0 when everything was made and checked. */
#include <errno.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static void fail(const char *f, ...) {
    va_list a;
    va_start(a, f);
    fputs("zfirm: error: ", stdout);
    vprintf(f, a);
    fputc('\n', stdout);
    va_end(a);
    exit(1);
}

static uint32_t le16(const uint8_t *p) { return p[0] | p[1] << 8; }
static uint32_t le24(const uint8_t *p) { return p[0] | p[1] << 8 | (uint32_t)p[2] << 16; }
static uint32_t le32(const uint8_t *p) { return p[0] | p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static void put16(uint8_t *p, uint32_t v) { p[0] = v, p[1] = v >> 8; }
static void put32(uint8_t *p, uint32_t v) { p[0] = v, p[1] = v >> 8, p[2] = v >> 16, p[3] = v >> 24; }

static void *grab(size_t n) {
    void *p = calloc(n ? n : 1, 1);
    if (!p)
        fail("out of memory (%zu bytes)", n);
    return p;
}

/* ---- SHA-1 ---- */
struct sha1 { uint32_t h[5]; uint64_t n; uint8_t b[64]; };
static uint32_t rol(uint32_t x, int k) { return x << k | x >> (32 - k); }
static void sha1_block(struct sha1 *s, const uint8_t *p) {
    uint32_t w[80], a = s->h[0], b = s->h[1], c = s->h[2], d = s->h[3], e = s->h[4];
    for (int i = 0; i < 16; i++)
        w[i] = (uint32_t)p[4 * i] << 24 | p[4 * i + 1] << 16 | p[4 * i + 2] << 8 | p[4 * i + 3];
    for (int i = 16; i < 80; i++)
        w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    for (int i = 0; i < 80; i++) {
        uint32_t f, k;
        if (i < 20) f = (b & c) | (~b & d), k = 0x5a827999;
        else if (i < 40) f = b ^ c ^ d, k = 0x6ed9eba1;
        else if (i < 60) f = (b & c) | (b & d) | (c & d), k = 0x8f1bbcdc;
        else f = b ^ c ^ d, k = 0xca62c1d6;
        uint32_t t = rol(a, 5) + f + e + k + w[i];
        e = d, d = c, c = rol(b, 30), b = a, a = t;
    }
    s->h[0] += a, s->h[1] += b, s->h[2] += c, s->h[3] += d, s->h[4] += e;
}
static void sha1_hex(const uint8_t *p, size_t n, char out[41]) {
    struct sha1 s = {{0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0}, 0, {0}};
    size_t i = 0;
    for (; i + 64 <= n; i += 64)
        sha1_block(&s, p + i);
    uint8_t t[128] = {0};
    size_t r = n - i, m = r < 56 ? 64 : 128;
    memcpy(t, p + i, r);
    t[r] = 0x80;
    uint64_t bits = (uint64_t)n * 8;
    for (int k = 0; k < 8; k++)
        t[m - 1 - k] = bits >> (8 * k);
    sha1_block(&s, t);
    if (m == 128)
        sha1_block(&s, t + 64);
    for (int k = 0; k < 5; k++)
        sprintf(out + 8 * k, "%08x", s.h[k]);
}

/* ---- LZX ----
 * The format as Microsoft documents it for cabinets: 16-bit little-endian words read from
 * the top bit down; a block is verbatim (1), aligned (2) or uncompressed (3), with a 24-bit
 * size; Huffman codes are canonical, their lengths sent as differences from the last
 * block's through a 20-symbol pretree; three repeated offsets R0 to R2; matches of 2 to
 * 257 bytes; x86 CALL (0xe8) offsets turned absolute by the encoder when the stream's
 * first bit says so. */
#define MAXBITS 16
struct tree { int n, tb; uint8_t len[656]; uint16_t fast[1 << 12]; uint16_t sym[656]; int count[MAXBITS + 1], first[MAXBITS + 1], index[MAXBITS + 1]; };

struct lzx {
    const uint8_t *in, *end;
    uint32_t buf; int left;
    uint8_t *win; uint32_t size, pos;
    uint32_t r0, r1, r2;
    int slots, header, intel, started; int32_t intel_size;
    int type; int32_t remaining; uint32_t block_len;
    struct tree pre, main, length, aligned;
};

static uint8_t extra[51];
static uint32_t base[51];
static void lzx_tables(void) {
    for (int i = 0, b = 0; i < 51; i++) {
        extra[i] = i < 4 ? 0 : (i - 2) / 2 > 17 ? 17 : (i - 2) / 2;
        base[i] = b;
        b += 1 << extra[i];
    }
}

static void need(struct lzx *z, int n) {
    while (z->left < n) {
        uint32_t w = z->in + 1 < z->end ? le16(z->in) : 0;
        z->in += 2;
        z->buf |= w << (16 - z->left);
        z->left += 16;
    }
}
static uint32_t peek(struct lzx *z, int n) { need(z, n); return z->buf >> (32 - n); }
static void drop(struct lzx *z, int n) { z->buf <<= n; z->left -= n; }
static uint32_t bits(struct lzx *z, int n) {
    if (!n)
        return 0;
    uint32_t v = peek(z, n);
    drop(z, n);
    return v;
}

static void tree_init(struct tree *t, int n, int tb) { t->n = n; t->tb = tb; }
static void tree_make(struct tree *t) {
    memset(t->count, 0, sizeof t->count);
    for (int i = 0; i < t->n; i++)
        t->count[t->len[i]]++;
    t->count[0] = 0;
    int code = 0, k = 0;
    for (int l = 1; l <= MAXBITS; l++) {
        code = (code + t->count[l - 1]) << 1;
        t->first[l] = code;
        t->index[l] = k;
        k += t->count[l];
    }
    int fill[MAXBITS + 1];
    memcpy(fill, t->index, sizeof fill);
    for (int i = 0; i < t->n; i++)
        if (t->len[i])
            t->sym[fill[t->len[i]]++] = i;
    for (int i = 0; i < 1 << t->tb; i++)
        t->fast[i] = 0xffff;
    int next[MAXBITS + 1];
    memcpy(next, t->first, sizeof next);
    for (int i = 0; i < t->n; i++) {
        int l = t->len[i];
        if (!l || l > t->tb)
            continue;
        int c = next[l]++, from = c << (t->tb - l), to = (c + 1) << (t->tb - l);
        for (int j = from; j < to; j++)
            t->fast[j] = i | l << 12;
    }
}
static int decode(struct lzx *z, struct tree *t) {
    uint32_t v = peek(z, MAXBITS);
    uint16_t f = t->fast[v >> (MAXBITS - t->tb)];
    if (f != 0xffff) {
        drop(z, f >> 12);
        return f & 0xfff;
    }
    for (int l = t->tb + 1; l <= MAXBITS; l++) {
        int c = v >> (MAXBITS - l);
        if (c - t->first[l] < t->count[l]) {
            drop(z, l);
            return t->sym[t->index[l] + c - t->first[l]];
        }
    }
    fail("an LZX code that no tree has");
    return 0;
}

static void lengths(struct lzx *z, struct tree *t, int from, int to) {
    for (int i = 0; i < 20; i++)
        z->pre.len[i] = bits(z, 4);
    tree_make(&z->pre);
    for (int i = from; i < to;) {
        int s = decode(z, &z->pre), n;
        if (s == 17) {
            for (n = 4 + bits(z, 4); n-- && i < to;)
                t->len[i++] = 0;
        } else if (s == 18) {
            for (n = 20 + bits(z, 5); n-- && i < to;)
                t->len[i++] = 0;
        } else if (s == 19) {
            n = 4 + bits(z, 1);
            int v = (t->len[i] + 17 - decode(z, &z->pre)) % 17;
            while (n-- && i < to)
                t->len[i++] = v;
        } else {
            t->len[i] = (t->len[i] + 17 - s) % 17;
            i++;
        }
    }
}

/* wbits: the window's size as a power of two (15 to 21) */
static void lzx_start(struct lzx *z, uint32_t wbits, const uint8_t *in, const uint8_t *end) {
    if (wbits < 15 || wbits > 21)
        fail("an LZX window of 2^%u bytes", wbits);
    memset(z, 0, sizeof *z);
    z->in = in, z->end = end;
    z->size = 1u << wbits;
    z->win = grab(z->size);
    z->r0 = z->r1 = z->r2 = 1;
    z->slots = wbits == 20 ? 42 : wbits == 21 ? 50 : wbits * 2;
    tree_init(&z->pre, 20, 6);
    tree_init(&z->main, 256 + z->slots * 8, 12);
    tree_init(&z->length, 249, 12);
    tree_init(&z->aligned, 8, 7);
}
static void lzx_end(struct lzx *z) { free(z->win); z->win = 0; }

/* Decodes n bytes into the window at z->pos (which must not wrap within them). */
static void lzx_run(struct lzx *z, uint32_t n) {
    if (!z->header) {
        if (bits(z, 1))
            z->intel = 1, z->intel_size = (int32_t)(bits(z, 16) << 16 | bits(z, 16));
        z->header = 1;
    }
    uint32_t goal = z->pos + n;
    if (goal > z->size)
        fail("an LZX run past its window");
    while (z->pos < goal) {
        if (z->remaining <= 0) {
            if (z->type == 3 && (z->block_len & 1))
                z->in++;                     /* an uncompressed block's odd byte */
            if (z->type == 3)
                z->buf = 0, z->left = 0;
            z->type = bits(z, 3);
            z->block_len = bits(z, 16) << 8;
            z->block_len |= bits(z, 8);
            z->remaining = z->block_len;
            if (z->type == 2) {
                for (int i = 0; i < 8; i++)
                    z->aligned.len[i] = bits(z, 3);
                tree_make(&z->aligned);
            }
            if (z->type == 1 || z->type == 2) {
                lengths(z, &z->main, 0, 256);
                lengths(z, &z->main, 256, z->main.n);
                tree_make(&z->main);
                if (z->main.len[0xe8])
                    z->started = 1;          /* x86 CALLs may come from here on */
                lengths(z, &z->length, 0, 249);
                tree_make(&z->length);
            } else if (z->type == 3) {
                need(z, 16);
                if (z->left > 16)
                    z->in -= 2;
                z->buf = 0, z->left = 0;
                z->started = 1;
                if (z->in + 12 > z->end)
                    fail("an LZX uncompressed block cut short");
                z->r0 = le32(z->in), z->r1 = le32(z->in + 4), z->r2 = le32(z->in + 8);
                z->in += 12;
            } else
                fail("an LZX block of type %d", z->type);
        }
        uint32_t run = goal - z->pos;
        if ((uint32_t)z->remaining < run)
            run = z->remaining;
        uint32_t stop = z->pos + run, mask = z->size - 1;
        if (z->type == 3) {
            if (z->in + run > z->end)
                fail("an LZX uncompressed block cut short");
            memcpy(z->win + z->pos, z->in, run);
            z->in += run;
            z->pos = stop;
            z->remaining -= run;
            continue;
        }
        uint32_t from = z->pos;
        while (z->pos < stop) {
            int s = decode(z, &z->main);
            if (s < 256) {
                z->win[z->pos++] = s;
                continue;
            }
            s -= 256;
            uint32_t len = s & 7, slot = s >> 3, off;
            if (len == 7)
                len += decode(z, &z->length);
            len += 2;
            if (slot == 0)
                off = z->r0;
            else if (slot == 1)
                off = z->r1, z->r1 = z->r0, z->r0 = off;
            else if (slot == 2)
                off = z->r2, z->r2 = z->r0, z->r0 = off;
            else {
                int x = extra[slot];
                off = base[slot] - 2;
                if (z->type == 2 && x > 3)
                    off += bits(z, x - 3) << 3, off += decode(z, &z->aligned);
                else if (z->type == 2 && x == 3)
                    off += decode(z, &z->aligned);
                else
                    off += bits(z, x);
                z->r2 = z->r1, z->r1 = z->r0, z->r0 = off;
            }
            if (z->pos + len > z->size)
                fail("an LZX match past its window");
            for (uint32_t i = 0; i < len; i++, z->pos++)
                z->win[z->pos] = z->win[(z->pos - off) & mask];
        }
        z->remaining -= z->pos - from;       /* a match may run on into the next block */
    }
    if (z->pos > goal)
        fail("an LZX match past the end of its frame");
}

/* x86 CALLs back to relative, curpos counted from `at` (the frame's place in the stream). */
static void lzx_e8(struct lzx *z, uint8_t *p, uint32_t n, uint32_t at) {
    if (!z->intel || !z->started || n <= 10)
        return;
    for (uint32_t i = 0; i < n - 10; i++) {
        if (p[i] != 0xe8)
            continue;
        int32_t a = (int32_t)le32(p + i + 1), cur = (int32_t)(at + i);
        if (a >= -cur && a < z->intel_size)
            put32(p + i + 1, (uint32_t)(a >= 0 ? a - cur : a + z->intel_size));
        i += 4;
    }
}

/* ---- the cabinet ---- */
struct cabfile { char name[64]; uint32_t size, at; };

static uint8_t *read_all(const char *path, size_t *n) {
    FILE *f = fopen(path, "rb");
    if (!f)
        fail("%s doesn't open (%s)", path, strerror(errno));
    fseek(f, 0, SEEK_END);
    long size = ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t *p = grab(size + 16);
    if (size < 0 || fread(p, 1, size, f) != (size_t)size)
        fail("%s doesn't read", path);
    fclose(f);
    *n = size;
    return p;
}

/* Unpacks the files named in want[] (NULL-ended) out of the cabinet's single LZX folder,
 * stopping after the last one needed. */
static void cab_unpack(const uint8_t *cab, size_t n, const char *const *want, uint8_t **out, uint32_t *outn) {
    if (n < 40 || memcmp(cab, "MSCF", 4))
        fail("not a cabinet file");
    uint32_t files_at = le32(cab + 16), flags = le16(cab + 30), nfolders = le16(cab + 26), nfiles = le16(cab + 28);
    uint32_t at = 36, hres = 0, fres = 0, dres = 0;
    if (flags & 4)
        hres = le16(cab + 36), fres = cab[38], dres = cab[39], at = 40 + hres;
    if (flags & 3)
        fail("a cabinet in several parts");
    if (nfolders != 1)
        fail("a cabinet of %u folders", nfolders);
    uint32_t data_at = le32(cab + at), nblocks = le16(cab + at + 4), type = le16(cab + at + 6);
    (void)fres;
    if ((type & 0xf) != 3)
        fail("a cabinet compressed with type 0x%x, not LZX", type);
    struct cabfile files[16];
    uint32_t end = 0;
    if (nfiles > 16)
        fail("a cabinet of %u files", nfiles);
    for (uint32_t i = 0, p = files_at; i < nfiles; i++) {
        files[i].size = le32(cab + p), files[i].at = le32(cab + p + 4);
        snprintf(files[i].name, sizeof files[i].name, "%s", (const char *)cab + p + 16);
        p += 17 + strlen((const char *)cab + p + 16);
        for (int w = 0; want[w]; w++)
            if (!strcmp(files[i].name, want[w]) && files[i].at + files[i].size > end)
                end = files[i].at + files[i].size;
    }
    /* the blocks' compressed bytes, joined: the LZX stream runs across them */
    size_t total = 0;
    for (uint32_t b = 0, p = data_at; b < nblocks; b++)
        total += le16(cab + p + 4), p += 8 + dres + le16(cab + p + 4);
    uint8_t *joined = grab(total + 16), *stream = grab(end + 16);
    uint32_t *frame_len = grab(nblocks * sizeof *frame_len);
    size_t j = 0;
    for (uint32_t b = 0, p = data_at; b < nblocks; b++) {
        uint32_t cn = le16(cab + p + 4);
        frame_len[b] = le16(cab + p + 6);
        if (p + 8 + dres + cn > n)
            fail("the cabinet is cut short");
        memcpy(joined + j, cab + p + 8 + dres, cn);
        j += cn;
        p += 8 + dres + cn;
    }
    struct lzx z;
    lzx_start(&z, (type >> 8) & 0x1f, joined, joined + total);
    uint32_t done = 0;
    for (uint32_t b = 0; b < nblocks && done < end; b++) {
        uint32_t f = frame_len[b];
        if (z.pos == z.size)
            z.pos = 0;
        uint32_t at_win = z.pos;
        lzx_run(&z, f);
        memcpy(stream + done, z.win + at_win, f < end - done ? f : end - done);
        if (b < 32768)
            lzx_e8(&z, stream + done, f < end - done ? f : end - done, done);
        done += f;
        if (z.left > 0)                      /* each frame ends on a 16-bit word */
            need(&z, 16);
        if (z.left & 15)
            drop(&z, z.left & 15);
        if ((b & 255) == 0)
            printf("zfirm: cabinet: %u of %u MB\n", done >> 20, end >> 20), fflush(stdout);
    }
    lzx_end(&z);
    if (done < end)
        fail("the cabinet's folder ends early");
    for (int w = 0; want[w]; w++) {
        out[w] = 0;
        for (uint32_t i = 0; i < nfiles; i++)
            if (!strcmp(files[i].name, want[w])) {
                out[w] = grab(files[i].size + 16);
                memcpy(out[w], stream + files[i].at, files[i].size);
                outn[w] = files[i].size;
            }
        if (!out[w])
            fail("the cabinet has no %s", want[w]);
    }
    free(joined);
    free(stream);
    free(frame_len);
}

/* ---- B000FF images and their ROM ---- */
struct rec { uint32_t addr, len; const uint8_t *data; };
struct rom {
    struct rec *recs; int nrecs;
    uint32_t start, delta;
    uint32_t nmods, nfiles, toc;
};

static int rec_cmp(const void *a, const void *b) {
    uint32_t x = ((const struct rec *)a)->addr, y = ((const struct rec *)b)->addr;
    return x < y ? -1 : x > y;
}

static void img_read(const struct rom *r, uint32_t addr, uint8_t *out, uint32_t n) {
    memset(out, 0, n);
    uint64_t end = (uint64_t)addr + n;
    int lo = 0, hi = r->nrecs;                   /* the last record starting at or before addr */
    while (hi - lo > 1) {
        int mid = (lo + hi) / 2;
        if (r->recs[mid].addr <= addr) lo = mid; else hi = mid;
    }
    for (int i = lo; i < r->nrecs && r->recs[i].addr < end; i++) {
        uint64_t a = r->recs[i].addr, b = a + r->recs[i].len;
        uint64_t s = a > addr ? a : addr, e = b < end ? b : end;
        if (s < e)
            memcpy(out + (s - addr), r->recs[i].data + (s - a), e - s);
    }
}
static void rom_read(const struct rom *r, uint32_t va, uint8_t *out, uint32_t n) { img_read(r, va - r->delta, out, n); }
static void rom_str(const struct rom *r, uint32_t va, char *out, int n) {
    uint8_t b[512];
    rom_read(r, va, b, sizeof b);
    int i = 0;
    for (; i < n - 1 && i < 512 && b[i]; i++)
        out[i] = b[i];
    out[i] = 0;
}

static void rom_open(struct rom *r, const uint8_t *p, uint32_t n, const char *name) {
    if (n < 15 || memcmp(p, "B000FF\n", 7))
        fail("%s isn't a B000FF image", name);
    memset(r, 0, sizeof *r);
    r->start = le32(p + 7);
    int cap = 1024;
    r->recs = grab(cap * sizeof *r->recs);
    for (uint32_t pos = 15; pos + 12 <= n;) {
        uint32_t addr = le32(p + pos), len = le32(p + pos + 4), sum = le32(p + pos + 8);
        pos += 12;
        if (addr == 0 && sum == 0)
            break;
        if (pos + len > n)
            fail("%s: a record cut short at 0x%08x", name, addr);
        uint32_t s = 0;
        for (uint32_t i = 0; i < len; i++)
            s += p[pos + i];
        if (s != sum)
            fail("%s: a bad checksum at 0x%08x", name, addr);
        if (r->nrecs == cap)
            cap *= 2, r->recs = realloc(r->recs, cap * sizeof *r->recs);
        if (!r->recs)
            fail("out of memory");
        r->recs[r->nrecs++] = (struct rec){addr, len, p + pos};
        pos += len;
    }
    qsort(r->recs, r->nrecs, sizeof *r->recs, rec_cmp);
    uint8_t m[12];
    img_read(r, r->start + 0x40, m, 12);
    if (memcmp(m, "ECEC", 4))
        fail("%s has no ECEC marker", name);
    uint32_t hdr_va = le32(m + 4), hdr_off = le32(m + 8);
    r->delta = hdr_va - (r->start + hdr_off);
    uint8_t h[84];
    rom_read(r, hdr_va, h, sizeof h);
    r->nmods = le32(h + 16), r->nfiles = le32(h + 48);
    r->toc = hdr_va + 84;
}

/* CEDecompressROM's way: a table of 3-byte block ends, then blocks of up to 4K, each its own
 * LZX stream after a 16-byte header (the window's size in bits, the block's decompressed size). */
static uint32_t ce_decompress(const uint8_t *in, uint32_t n, uint8_t *out, uint32_t size) {
    if (n <= 2)
        return 0;
    uint32_t first = le24(in), blocks = first ? ((first - 1) >> 12) + 2 : 2;
    uint32_t at = blocks * 3, done = 0;
    if (at > n)
        fail("a compressed ROM item's table runs past it");
    for (uint32_t b = 1, t = 3; b < blocks && done < size; b++, t += 3) {
        uint32_t next = le24(in + t);
        if (next > n || next < at + 16)
            fail("a compressed ROM block out of place");
        uint32_t wbits = le32(in + at), bsize = le32(in + at + 4);
        if (done + bsize > size + 4096)
            fail("a compressed ROM block bigger than its item");
        struct lzx z;
        lzx_start(&z, wbits, in + at + 16, in + next);
        if (bsize > z.size)
            fail("a compressed ROM block bigger than its window");
        lzx_run(&z, bsize);
        memcpy(out + done, z.win, bsize);
        lzx_e8(&z, out + done, bsize, 0);
        lzx_end(&z);
        done += bsize;
        at = next;
    }
    return done;
}

struct section { uint32_t vsize, rva, psize, dataptr, realaddr, flags; uint8_t *data; };
struct module {
    char name[128];
    uint16_t objcnt, imageflags, subsysmajor, subsysminor, subsys;
    uint32_t entryrva, vbase, stackmax, vsize, timestamp, units[9][2];
    struct section sec[16];
};

static int find_module(const struct rom *r, const char *name, struct module *m) {
    for (uint32_t i = 0; i < r->nmods; i++) {
        uint8_t t[32];
        rom_read(r, r->toc + i * 32, t, 32);
        rom_str(r, le32(t + 16), m->name, sizeof m->name);
        if (strcmp(m->name, name))
            continue;
        uint8_t e[110];
        rom_read(r, le32(t + 20), e, sizeof e);
        m->objcnt = le16(e), m->imageflags = le16(e + 2), m->entryrva = le32(e + 4), m->vbase = le32(e + 8);
        m->subsysmajor = le16(e + 12), m->subsysminor = le16(e + 14), m->stackmax = le32(e + 16);
        m->vsize = le32(e + 20), m->timestamp = le32(e + 32);
        for (int u = 0; u < 9; u++)
            m->units[u][0] = le32(e + 36 + 8 * u), m->units[u][1] = le32(e + 40 + 8 * u);
        m->subsys = le16(e + 108);
        if (m->objcnt > 16)
            fail("%s has %u sections", name, m->objcnt);
        for (int s = 0; s < m->objcnt; s++) {
            uint8_t o[24];
            rom_read(r, le32(t + 24) + s * 24, o, 24);
            struct section *x = &m->sec[s];
            x->vsize = le32(o), x->rva = le32(o + 4), x->psize = le32(o + 8);
            x->dataptr = le32(o + 12), x->realaddr = le32(o + 16), x->flags = le32(o + 20);
            x->data = grab(x->vsize + 4096);
            if (!x->psize)
                continue;
            uint8_t *raw = grab(x->psize + 16);
            rom_read(r, x->dataptr, raw, x->psize);
            if (x->flags & 0x2000)
                ce_decompress(raw, x->psize, x->data, x->vsize);
            else
                memcpy(x->data, raw, x->psize < x->vsize ? x->psize : x->vsize);
            free(raw);
        }
        return 1;
    }
    return 0;
}

/* A file of the ROM, decompressed; NULL if it has none of that name. */
static uint8_t *find_file(const struct rom *r, const char *name, uint32_t *n) {
    uint32_t at = r->toc + r->nmods * 32;
    for (uint32_t i = 0; i < r->nfiles; i++, at += 28) {
        uint8_t t[28];
        char fname[256];
        rom_read(r, at, t, 28);
        rom_str(r, le32(t + 20), fname, sizeof fname);
        if (strcmp(fname, name))
            continue;
        uint32_t attrs = le32(t), real = le32(t + 12), comp = le32(t + 16), load = le32(t + 24);
        uint8_t *out = grab(real + 4096);
        if (attrs & 0x800) {
            uint8_t *raw = grab(comp + 16);
            rom_read(r, load, raw, comp);
            *n = ce_decompress(raw, comp, out, real);
            free(raw);
        } else
            rom_read(r, load, out, real), *n = real;
        return out;
    }
    return 0;
}

/* ---- the modules as PE files (tools/mkpe.py), then as mapped (zlink image_blocks) ---- */
static uint32_t align(uint32_t n, uint32_t a) { return (n + a - 1) / a * a; }

static const char *sec_name(const struct module *m, const struct section *s) {
    static const int unit[3] = {2, 3, 5};    /* resource, exception, fixup */
    static const char *const name[3] = {".rsrc", ".pdata", ".reloc"};
    for (int i = 0; i < 3; i++)
        if (m->units[unit[i]][0] == s->rva && m->units[unit[i]][1])
            return name[i];
    if (s->flags & 0x20) return ".text";
    if (s->flags & 0x80) return ".bss";
    return s->flags & 0x80000000u ? ".data" : ".rdata";
}

struct block { uint32_t va, len; uint8_t *data; };

/* Appends the module's blocks: its PE headers, then each section's file copy (mkpe drops
 * the trailing zeros and pads to 0x200; the loader's block is the smaller of that and the
 * section's virtual size). */
static int module_blocks(const struct module *m, struct block *out) {
    int order[16], n = m->objcnt;
    for (int i = 0; i < n; i++)
        order[i] = i;
    for (int i = 1; i < n; i++)                  /* by rva, a stable insertion sort */
        for (int k = i; k > 0 && m->sec[order[k - 1]].rva > m->sec[order[k]].rva; k--) {
            int t = order[k]; order[k] = order[k - 1]; order[k - 1] = t;
        }
    uint8_t *h = grab(0x400);
    h[0] = 'M', h[1] = 'Z';
    put32(h + 0x3c, 0x80);
    memcpy(h + 0x80, "PE\0\0", 4);
    put16(h + 0x84, 0x1c2), put16(h + 0x86, n), put32(h + 0x88, m->timestamp);
    put16(h + 0x94, 224), put16(h + 0x96, m->imageflags);
    uint32_t raw_ptr = 0x400, code = 0, idata = 0, udata = 0, base_code = 0, base_data = 0, top = m->vsize;
    int nb = 1;
    for (int i = 0; i < n; i++) {
        const struct section *s = &m->sec[order[i]];
        uint32_t body = s->vsize;
        while (body && !s->data[body - 1])
            body--;
        uint32_t rawsize = body ? align(body, 0x200) : 0, ptr = rawsize ? raw_ptr : 0, flags = s->flags & ~0x2000u;
        uint8_t *sh = h + 0x98 + 224 + 40 * i;
        strncpy((char *)sh, sec_name(m, s), 8);
        put32(sh + 8, s->vsize), put32(sh + 12, s->rva), put32(sh + 16, rawsize), put32(sh + 20, ptr);
        put32(sh + 36, flags);
        raw_ptr += rawsize;
        if (flags & 0x20) {
            code += align(s->vsize, 0x200);
            if (!base_code) base_code = s->rva;
        } else if (flags & 0x80)
            udata += align(s->vsize, 0x200);
        else {
            idata += align(s->vsize, 0x200);
            if (!base_data) base_data = s->rva;
        }
        if (s->rva + s->vsize > top)
            top = s->rva + s->vsize;
        uint32_t len = s->vsize ? (s->vsize < rawsize ? s->vsize : rawsize) : rawsize;
        uint8_t *d = grab(len);
        memcpy(d, s->data, len < s->vsize ? len : s->vsize);
        out[nb++] = (struct block){m->vbase + s->rva, len, d};
    }
    uint8_t *o = h + 0x98;
    put16(o, 0x10b), o[2] = 6, o[3] = 0;
    put32(o + 4, code), put32(o + 8, idata), put32(o + 12, udata), put32(o + 16, m->entryrva);
    put32(o + 20, base_code), put32(o + 24, base_data), put32(o + 28, m->vbase);
    put32(o + 32, 0x1000), put32(o + 36, 0x200);
    put16(o + 40, m->subsysmajor), put16(o + 42, m->subsysminor), put16(o + 44, 0), put16(o + 46, 0);
    put16(o + 48, m->subsysmajor), put16(o + 50, m->subsysminor);
    put32(o + 52, 0), put32(o + 56, align(top, 0x1000)), put32(o + 60, 0x400), put32(o + 64, 0);
    put16(o + 68, m->subsys), put16(o + 70, 0);
    put32(o + 72, m->stackmax), put32(o + 76, 0x1000), put32(o + 80, 0x100000), put32(o + 84, 0x1000);
    put32(o + 88, 0), put32(o + 92, 16);
    static const int dir[9] = {0, 1, 2, 3, 4, 5, 6, 7, 9};   /* the e32 units' data directories */
    for (int u = 0; u < 9; u++)
        if (m->units[u][1])
            put32(o + 96 + 8 * dir[u], m->units[u][0]), put32(o + 100 + 8 * dir[u], m->units[u][1]);
    out[0] = (struct block){m->vbase, 0x400, h};
    return nb;
}

/* ---- the recipe and the work ---- */
static void mkdirs(const char *path) {
    char p[1024];
    snprintf(p, sizeof p, "%s", path);
    for (char *c = p + 1; *c; c++)
        if (*c == '/') {
            *c = 0;
            mkdir(p, 0700);
            *c = '/';
        }
    mkdir(p, 0700);
}

static void write_file(const char *path, const uint8_t *p, size_t n) {
    char tmp[1100];
    snprintf(tmp, sizeof tmp, "%s.part", path);
    FILE *f = fopen(tmp, "wb");
    if (!f || fwrite(p, 1, n, f) != n || fclose(f))
        fail("%s doesn't write (%s)", path, strerror(errno));
    if (rename(tmp, path))
        fail("%s doesn't write (%s)", path, strerror(errno));
}

int main(int argc, char **argv) {
    if (argc != 4) {
        printf("usage: zfirm CAB RECIPE OUT\n");
        return 2;
    }
    lzx_tables();
    size_t cabn, recn;
    uint8_t *cab = read_all(argv[1], &cabn), *recipe = read_all(argv[2], &recn);
    recipe[recn] = 0;
    char want_cab[41] = "", got[41];
    char *line, *save;
    for (line = strtok_r((char *)recipe, "\n", &save); line; line = strtok_r(0, "\n", &save))
        if (!strncmp(line, "cab ", 4))
            snprintf(want_cab, sizeof want_cab, "%s", line + 4);
    printf("zfirm: checking the firmware file\n"), fflush(stdout);
    sha1_hex(cab, cabn, got);
    if (strcmp(got, want_cab))
        fail("this isn't the Zune HD 4.5 firmware (PavoBaseline.cab): its SHA-1 is %s", got);
    static const char *const want[] = {"NK.bin", "EXT.bin", 0};
    uint8_t *bin[2];
    uint32_t binn[2];
    cab_unpack(cab, cabn, want, bin, binn);
    free(cab);
    struct rom roms[2];
    rom_open(&roms[0], bin[0], binn[0], "NK.bin");
    rom_open(&roms[1], bin[1], binn[1], "EXT.bin");
    printf("zfirm: the ROM: %u and %u modules, %u and %u files\n", roms[0].nmods, roms[1].nmods,
           roms[0].nfiles, roms[1].nfiles), fflush(stdout);

    /* the recipe again, now that it's split into lines (strtok_r left NULs between them) */
    char out_dir[1024], win_dir[1100], path[1400];
    snprintf(out_dir, sizeof out_dir, "%s", argv[3]);
    snprintf(win_dir, sizeof win_dir, "%s/Windows", out_dir);
    mkdirs(win_dir);
    struct block *blocks = grab(4 * 17 * sizeof *blocks);
    int nblocks = 0, files = 0;
    uint32_t fills = 0;
    char want_image[41] = "";
    uint32_t image_size = 0;
    for (char *p = (char *)recipe; p < (char *)recipe + recn; p += strlen(p) + 1) {
        if (!strncmp(p, "module ", 7)) {
            struct module m;
            memset(&m, 0, sizeof m);
            if (!find_module(&roms[1], p + 7, &m) && !find_module(&roms[0], p + 7, &m))
                fail("the ROM has no module %s", p + 7);
            if (nblocks + 17 > 4 * 17)
                fail("too many modules");
            nblocks += module_blocks(&m, blocks + nblocks);
            for (int s = 0; s < m.objcnt; s++)
                free(m.sec[s].data);
            printf("zfirm: module %s\n", p + 7), fflush(stdout);
        } else if (!strncmp(p, "fill ", 5)) {
            uint32_t va, v;
            if (sscanf(p + 5, "%x %x", &va, &v) != 2)
                fail("a bad recipe line: %s", p);
            int done = 0;
            for (int b = 0; b < nblocks && !done; b++)
                if (blocks[b].va <= va && va + 4 <= blocks[b].va + blocks[b].len)
                    put32(blocks[b].data + (va - blocks[b].va), v), done = 1;
            if (!done)
                fail("import slot 0x%08x lies in no section", va);
            fills++;
        } else if (!strncmp(p, "image ", 6)) {
            if (sscanf(p + 6, "%40s %u", want_image, &image_size) != 2)
                fail("a bad recipe line: %s", p);
        } else if (!strncmp(p, "bytes ", 6)) {
            char name[256], mod[128], sum[41];
            uint32_t rva, size, done = 0;
            if (sscanf(p + 6, "%255s %127s %x %u %40s", name, mod, &rva, &size, sum) != 5)
                fail("a bad recipe line: %s", p);
            struct module m;
            memset(&m, 0, sizeof m);
            if (!find_module(&roms[1], mod, &m) && !find_module(&roms[0], mod, &m))
                fail("the ROM has no module %s", mod);
            uint8_t *d = grab(size);
            for (int s = 0; s < m.objcnt && !done; s++)
                if (m.sec[s].rva <= rva && rva + size <= m.sec[s].rva + m.sec[s].vsize)
                    memcpy(d, m.sec[s].data + (rva - m.sec[s].rva), size), done = 1;
            for (int s = 0; s < m.objcnt; s++)
                free(m.sec[s].data);
            sha1_hex(d, size, got);
            if (!done || strcmp(got, sum))
                fail("%s's bytes for %s don't come out as they should", mod, name);
            snprintf(path, sizeof path, "%s/%s", out_dir, name);
            write_file(path, d, size);
            free(d);
        } else if (!strncmp(p, "file ", 5)) {
            char name[256], sum[41];
            uint32_t size, n = 0;
            if (sscanf(p + 5, "%255s %40s %u", name, sum, &size) != 3)
                fail("a bad recipe line: %s", p);
            uint8_t *d = find_file(&roms[1], name, &n);
            if (!d)
                d = find_file(&roms[0], name, &n);
            if (!d)
                fail("the ROM has no file %s", name);
            sha1_hex(d, n, got);
            if (n != size || strcmp(got, sum))
                fail("%s doesn't come out as it should", name);
            snprintf(path, sizeof path, "%s/%s", win_dir, name);
            write_file(path, d, n);
            free(d);
            if (++files % 20 == 0)
                printf("zfirm: %d files\n", files), fflush(stdout);
        }
    }
    size_t total = 0;
    for (int b = 0; b < nblocks; b++)
        total += blocks[b].len;
    uint8_t *image = grab(total);
    size_t at = 0;
    for (int b = 0; b < nblocks; b++)
        memcpy(image + at, blocks[b].data, blocks[b].len), at += blocks[b].len;
    sha1_hex(image, total, got);
    if (total != image_size || strcmp(got, want_image))
        fail("image.bin doesn't come out as it should (%zu bytes, SHA-1 %s)", total, got);
    snprintf(path, sizeof path, "%s/image.bin", out_dir);
    write_file(path, image, total);
    printf("zfirm: done: image.bin (%zu bytes, %d blocks, %u import slots) and %d files\n", total, nblocks, fills, files);
    return 0;
}
