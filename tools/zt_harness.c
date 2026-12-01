/* zt_harness.c: runs ZuneEmuTrials' trials against the recompiled C.
 * tools/ztest.py links it with one module's object and the generated zt_<module>.c
 * (a call thunk per function, z_call, a stand-in per import) and runs it on the Android
 * emulator (arm64 under Google's ARM translation) or a phone:
 *   zt <dir>    reads image.txt, image.bin and trials.txt, writes rebuilt.txt
 * The world each trial sees is defined twice, here and in
 * ghidra/scripts/ZuneEmuTrials.java; keep the two in step (docs/testing.md). */
#define _GNU_SOURCE
#include <inttypes.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define NULL_END 0x10000u
#define STACK_LO 0x1e000000u
#define STACK_HI 0x1f000000u
#define GUARD 0x100000u
#define WIN_LO 0x20000000u
#define HEAP_LO 0x30000000u
#define HEAP_HI 0x38000000u
#define KDATA 0xffffc000u
#define HUGE 0x1000000u
#define PAGE 0x1000u
#define MEM(a) ((uint8_t *)(uintptr_t)(uint32_t)(a))

int zt_call(uint32_t addr, const uint64_t *a, uint64_t *r, int *rsize);   /* generated */

static uint32_t mix(uint32_t x) {
    x ^= x >> 16; x *= 0x7feb352du; x ^= x >> 15; x *= 0x846ca68bu; x ^= x >> 16;
    return x;
}

static uint32_t word(uint32_t a, uint32_t seed) {
    uint32_t x = mix(a ^ seed);
    switch (x & 3) {
    case 0: return 0;
    case 1: return (x >> 8) & 0xff;
    case 2: return WIN_LO + ((x >> 2) & 0x0ffffffcu);
    default: return mix(x + 0x9e3779b9u) | 0x80000000u;
    }
}

static uint32_t mseed;

static void hash_fill(uint8_t *p, uint32_t a, uint32_t n) {
    for (uint32_t i = 0; i < n; i++) {
        uint32_t x = a + i;
        p[i] = (uint8_t)(word(x & ~3u, mseed) >> (8 * (x & 3)));
    }
}

/* ---- the image: one span of pages holding every block; gaps are hash memory ---- */

struct block { uint32_t start, size; uint64_t off; };
static struct block blocks[64];
static int nblocks;
static uint8_t *image_bytes;
static uint32_t span_lo, span_hi;
static uint8_t *span_init;          /* this trial's initial content of the span */

static void die(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    exit(2);
}

static void *map_fixed(uint32_t a, uint32_t n, int prot) {
    void *p = mmap((void *)(uintptr_t)a, n, prot, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE |
                   MAP_FIXED_NOREPLACE, -1, 0);
    return p == MAP_FAILED || p != (void *)(uintptr_t)a ? NULL : p;
}

static void load_image(const char *dir) {
    char path[512], line[256];
    snprintf(path, sizeof path, "%s/image.txt", dir);
    FILE *f = fopen(path, "r");
    if (!f) die("no %s", path);
    span_lo = 0xffffffffu;
    while (fgets(line, sizeof line, f) && nblocks < 64) {
        struct block *b = &blocks[nblocks++];
        sscanf(line, "%" SCNx32 " %" SCNx32 " %" SCNx64, &b->start, &b->size, &b->off);
        if (b->start < span_lo) span_lo = b->start;
        if (b->start + b->size > span_hi) span_hi = b->start + b->size;
    }
    fclose(f);
    span_lo &= ~(PAGE - 1);
    span_hi = (span_hi + PAGE - 1) & ~(PAGE - 1);
    snprintf(path, sizeof path, "%s/image.bin", dir);
    f = fopen(path, "rb");
    if (!f) die("no %s", path);
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    image_bytes = malloc(n);
    if (fread(image_bytes, 1, n, f) != (size_t)n) die("short read %s", path);
    fclose(f);
    if (!map_fixed(span_lo, span_hi - span_lo, PROT_READ | PROT_WRITE))
        die("image %08x-%08x: address range taken (see /proc/self/maps)", span_lo, span_hi);
    span_init = malloc(span_hi - span_lo);
}

static void reset_image(void) {
    hash_fill(span_init, span_lo, span_hi - span_lo);
    for (int i = 0; i < nblocks; i++)
        memcpy(span_init + (blocks[i].start - span_lo), image_bytes + blocks[i].off, blocks[i].size);
    memcpy((void *)(uintptr_t)span_lo, span_init, span_hi - span_lo);
}

/* ---- hash memory: the window (heap at its top) and KData, reserved at start, and
 * pages made readable and filled when first touched ---- */

#define MAXPAGES 65536
static uint32_t pages[MAXPAGES];
static int npages;

static int hashmem(uint32_t a) { return (a >= WIN_LO && a < HEAP_HI) || (a >= KDATA && a < KDATA + PAGE); }

/* the first address in [a, a+n) without memory, or -1 (ZuneEmuTrials.hole) */
static int64_t hole(uint64_t a, uint64_t n) {
    uint64_t mem[4][2] = {{span_lo, span_hi}, {STACK_LO, STACK_HI}, {WIN_LO, HEAP_HI}, {KDATA, KDATA + PAGE}};
    uint64_t x = a, e = a + n;
    while (x < e) {
        int in = 0;
        for (int i = 0; i < 4; i++) {
            if (x >= mem[i][0] && x < mem[i][1]) { x = mem[i][1]; in = 1; break; }
        }
        if (!in) return (int64_t)x;
    }
    return -1;
}

static int cmp_u32(const void *x, const void *y) {
    uint32_t a = *(const uint32_t *)x, b = *(const uint32_t *)y;
    return a < b ? -1 : a > b;
}

/* ---- ending a trial ---- */

static int verbose;   /* $ZT_VERBOSE: 1 trials, 2 also signals */
static sigjmp_buf trial_jb;
static volatile int in_trial;
static char end[128];

static _Noreturn void stop(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(end, sizeof end, fmt, ap);
    va_end(ap);
    siglongjmp(trial_jb, 1);
}

/* make a hash-memory page readable and fill it */
static void map_page(uint32_t page) {
    if (npages == MAXPAGES) stop("error:too many pages");
    if (mprotect(MEM(page), PAGE, PROT_READ | PROT_WRITE)) stop("crash:mprotect:%x", page);
    hash_fill(MEM(page), page, PAGE);
    pages[npages++] = page;
}

static void on_signal(int sig, siginfo_t *si, void *uc) {
    (void)uc;
    uintptr_t a = (uintptr_t)si->si_addr;
    if (verbose > 1) {
        char b[96];
        int k = snprintf(b, sizeof b, "signal %d at %" PRIxPTR "\n", sig, a);
        write(2, b, k);
    }
    if (!in_trial) {
        fprintf(stderr, "signal %d at %" PRIxPTR " outside a trial\n", sig, a);
        _exit(3);
    }
    if (sig == SIGALRM) stop("timeout");
    if (sig != SIGSEGV) stop("crash:%d:%" PRIxPTR, sig, a);
    if (a >= 0x100000000ull) stop("crash:segv:%" PRIxPTR, a);   /* a 64-bit pointer: a bug in the C */
    if (a >= STACK_LO - GUARD && a < STACK_LO) stop("stackov");
    if (!hashmem((uint32_t)a)) stop("fault:%" PRIxPTR, a);
    map_page((uint32_t)a & ~(PAGE - 1));
}

void halt_baddata(void) { stop("baddata"); }

void zt_jump(uint32_t a) { stop("jump:%x", a); }

/* ---- the import stand-ins (ZuneEmuTrials.Trial.real / alloc) ---- */

struct logline { char text[256]; };
static struct logline *log_lines;
static int nlog, maxlog = 4096;
static uint32_t heap;
struct size_rec { uint32_t p, n; };
static struct size_rec sizes[65536];
static int nsizes;

static void check(uint64_t a, uint64_t n) {
    if (n == 0) return;
    int64_t h = hole(a, n);
    if (h < 0) return;
    if (h >= STACK_LO - GUARD && h < STACK_LO) stop("stackov");
    stop("fault:%" PRIx64, (uint64_t)h);
}

/* Under translation, libc's memcpy and memset run as native host code, and a fault inside
 * them can't reach on_signal: the process dies. So hash memory is touched from translated
 * code first (a read per page maps it), and only then handed to libc. */
static void touch(uint64_t a, uint64_t n) {
    if (n == 0) return;
    for (uint64_t p = a & ~(uint64_t)(PAGE - 1); p < a + n; p += PAGE) {
        volatile uint8_t *q = MEM(p < a ? a : p);
        (void)*q;
    }
}

static uint64_t rd(uint64_t a, int n) {
    uint64_t v = 0;
    for (int i = 0; i < n; i++) v |= (uint64_t)((volatile uint8_t *)MEM(a))[i] << (8 * i);
    return v;
}

static void wr(uint64_t a, int n, uint64_t v) {
    for (int i = 0; i < n; i++) ((volatile uint8_t *)MEM(a))[i] = (uint8_t)(v >> (8 * i));
}

static uint32_t alloc(uint64_t n, int zero) {
    if (n > HUGE) return 0;
    uint32_t p = heap, step = n < 16 ? 16 : (uint32_t)((n + 15) & ~15ull);
    if ((uint64_t)p + step > HEAP_HI) return 0;
    heap += step;
    if (nsizes < 65536) sizes[nsizes++] = (struct size_rec){p, (uint32_t)n};
    if (zero) {
        touch(p, n);
        memset(MEM(p), 0, n);
    }
    return p;
}

static uint32_t re_alloc(uint64_t old, uint64_t n) {
    uint32_t p = alloc(n, 0);
    if (p && old) {
        for (int i = nsizes - 1; i >= 0; i--) {
            if (sizes[i].p != old) continue;
            uint64_t k = sizes[i].n < n ? sizes[i].n : n;
            check(old, k);
            touch(old, k);
            touch(p, k);
            memmove(MEM(p), MEM(old), k);
            break;
        }
    }
    return p;
}

static uint64_t str_len(uint64_t a, int unit) {
    for (uint64_t i = 0; ; i++) {
        if (i > HUGE) stop("huge");
        check(a + i * unit, unit);
        if (rd(a + i * unit, unit) == 0) return i;
    }
}

static uint64_t cmp(uint64_t a, uint64_t b, uint64_t n, int unit, int to_nul) {
    for (uint64_t i = 0; i < n; i++) {
        if (i > HUGE) stop("huge");
        check(a + i * unit, unit);
        check(b + i * unit, unit);
        uint64_t x = rd(a + i * unit, unit), y = rd(b + i * unit, unit);
        if (x != y) return x < y ? 0xffffffffu : 1;
        if (to_nul && x == 0) return 0;
    }
    return 0;
}

/* 1 and *r set: a quiet stand-in (not logged) */
static int real(const char *n, const uint64_t *a, uint64_t *r) {
    if (!strcmp(n, "memcpy") || !strcmp(n, "memmove")) {
        if (a[2] > HUGE) stop("huge");
        check(a[1], a[2]);
        check(a[0], a[2]);
        touch(a[1], a[2]);
        touch(a[0], a[2]);
        memmove(MEM(a[0]), MEM(a[1]), a[2]);
        *r = a[0];
    } else if (!strcmp(n, "memset")) {
        if (a[2] > HUGE) stop("huge");
        check(a[0], a[2]);
        touch(a[0], a[2]);
        memset(MEM(a[0]), (int)(uint8_t)a[1], a[2]);
        *r = a[0];
    } else if (!strcmp(n, "memcmp")) {
        *r = cmp(a[0], a[1], a[2], 1, 0);
    } else if (!strcmp(n, "wcslen")) {
        *r = str_len(a[0], 2);
    } else if (!strcmp(n, "wcsnlen")) {
        uint64_t k = str_len(a[0], 2);
        *r = a[1] < k ? a[1] : k;
    } else if (!strcmp(n, "wcscmp")) {
        *r = cmp(a[0], a[1], UINT64_MAX >> 1, 2, 1);
    } else if (!strcmp(n, "wcsncmp")) {
        *r = cmp(a[0], a[1], a[2], 2, 1);
    } else if (!strcmp(n, "__rt_udiv") || !strcmp(n, "__rt_sdiv")) {
        uint32_t d = (uint32_t)a[0], x = (uint32_t)a[1], q, m;
        if (d == 0) stop("div0");
        if (n[5] == 'u') { q = x / d; m = x % d; }
        else if ((int32_t)d == -1) { q = 0u - x; m = 0; }   /* INT_MIN / -1 wraps */
        else { q = (uint32_t)((int32_t)x / (int32_t)d); m = (uint32_t)((int32_t)x % (int32_t)d); }
        *r = ((uint64_t)m << 32) | q;
    } else if (!strcmp(n, "__rt_sdiv64by64") || !strcmp(n, "__rt_udiv64by64")) {
        if (a[1] == 0) stop("div0");
        if (n[5] == 'u') *r = a[0] / a[1];
        else if ((int64_t)a[1] == -1) *r = 0 - a[0];
        else *r = (uint64_t)((int64_t)a[0] / (int64_t)a[1]);
    } else if (!strcmp(n, "__rt_srsh")) {
        *r = a[1] >= 64 ? (uint64_t)((int64_t)a[0] >> 63) : (uint64_t)((int64_t)a[0] >> a[1]);
    } else if (!strcmp(n, "InterlockedIncrement") || !strcmp(n, "InterlockedDecrement")) {
        check(a[0], 4);
        uint32_t v = (uint32_t)rd(a[0], 4) + (n[11] == 'I' ? 1 : -1);
        wr(a[0], 4, v);
        *r = v;
    } else if (!strcmp(n, "InterlockedExchange")) {
        check(a[0], 4);
        *r = rd(a[0], 4);
        wr(a[0], 4, a[1]);
    } else if (!strcmp(n, "InterlockedCompareExchange")) {
        check(a[0], 4);
        *r = rd(a[0], 4);
        if (*r == (uint32_t)a[2]) wr(a[0], 4, a[1]);
    } else {
        return 0;
    }
    return 1;
}

static int allocator(const char *n, const uint64_t *a, uint64_t *r) {
    if (!strcmp(n, "HeapAlloc")) *r = alloc(a[2], (a[1] & 8) != 0);
    else if (!strcmp(n, "LocalAlloc")) *r = alloc(a[1], (a[0] & 0x40) != 0);
    else if (!strcmp(n, "malloc") || !strcmp(n, "operator_new") || !strcmp(n, "operator_new__")) *r = alloc(a[0], 0);
    else if (!strcmp(n, "realloc")) *r = re_alloc(a[0], a[1]);
    else if (!strcmp(n, "HeapReAlloc")) *r = re_alloc(a[2], a[3]);
    else return 0;
    return 1;
}

static uint64_t mask(int size) { return size >= 8 ? UINT64_MAX : (1ull << (8 * size)) - 1; }

uint64_t zt_import(const char *name, int n, const uint64_t *a, const int *sz, int rsize) {
    uint64_t args[16] = {0}, r = 0;
    for (int i = 0; i < n && i < 16; i++) args[i] = a[i] & mask(sz[i]);
    if (real(name, args, &r)) return r;
    allocator(name, args, &r);
    if (nlog < maxlog) {
        char *t = log_lines[nlog++].text;
        int k = snprintf(t, 256, "I %s", name);
        for (int i = 0; i < n && k < 200; i++) k += snprintf(t + k, 256 - k, " %0*" PRIx64, 2 * sz[i], args[i]);
        if (rsize) snprintf(t + k, 256 - k, " = %0*" PRIx64, 2 * rsize, r & mask(rsize));
        else snprintf(t + k, 256 - k, " = -");
    }
    return r;
}

/* ---- the trials ---- */

static FILE *out;   /* the report being written, in the child */
static const char *dir;

static void diff_range(uint32_t lo, const uint8_t *now, const uint8_t *init, uint32_t n) {
    for (uint32_t i = 0; i < n; ) {
        if (now[i] == init[i]) { i++; continue; }
        uint32_t s = i;
        fprintf(out, "W %08x ", lo + s);
        while (i < n && now[i] != init[i]) fprintf(out, "%02x", now[i++]);
        fputc('\n', out);
    }
}

static void report(uint32_t fn, int seed, uint64_t ret, int rsize) {
    fprintf(out, "T %08x %d\n", fn, seed);
    for (int i = 0; i < nlog; i++) fprintf(out, "%s\n", log_lines[i].text);
    /* changed bytes, in address order: hash pages below the image, the image, above */
    qsort(pages, npages, sizeof pages[0], cmp_u32);
    uint8_t init[PAGE];
    int i = 0;
    for (; i < npages && pages[i] < span_lo; i++) {
        hash_fill(init, pages[i], PAGE);
        diff_range(pages[i], MEM(pages[i]), init, PAGE);
    }
    diff_range(span_lo, MEM(span_lo), span_init, span_hi - span_lo);
    for (; i < npages; i++) {
        hash_fill(init, pages[i], PAGE);
        diff_range(pages[i], MEM(pages[i]), init, PAGE);
    }
    if (!strcmp(end, "ret") && rsize) fprintf(out, "R ret %0*" PRIx64 "\n", 2 * rsize, ret & mask(rsize));
    else fprintf(out, "R %s -\n", end);
}

static int outfd;

/* Under translation a fault in some instructions (a floating-point load, say) can't be
 * passed to on_signal and kills the process. So the pages the original touched are
 * mapped before the call (ZuneEmuTrials lists them), and the trials run in a child
 * process; when one kills it, a new child goes on with the next trial (runner). */
static void trial(uint32_t fn, int seed, const uint64_t *a, const uint32_t *pre, int npre) {
    for (int i = 0; i < npages; i++) mprotect(MEM(pages[i]), PAGE, PROT_NONE);   /* the last trial's */
    npages = 0;
    reset_image();
    heap = HEAP_LO;
    nsizes = nlog = 0;
    /* the stack below this frame reads as zero, as in the emulator */
    volatile char here;
    uint32_t sp = (uint32_t)(uintptr_t)&here & ~15u;
    uint32_t lo = sp - (2u << 20) > STACK_LO ? sp - (2u << 20) : STACK_LO;
    memset(MEM(lo), 0, sp - 512 - lo);
    uint64_t ret = 0;
    int rsize = 0;
    strcpy(end, "ret");
    if (verbose) fprintf(stderr, "trial %08x %d\n", fn, seed);
    in_trial = 1;
    alarm(5);
    if (!sigsetjmp(trial_jb, 1)) {
        for (int i = 0; i < npre; i++) map_page(pre[i]);
        if (!zt_call(fn, a, &ret, &rsize)) strcpy(end, "error:no such function");
    }
    alarm(0);
    in_trial = 0;
    char *buf;
    size_t len;
    out = open_memstream(&buf, &len);
    report(fn, seed, ret, rsize);
    fclose(out);
    if (write(outfd, buf, len) != (ssize_t)len) _exit(4);
}

static void *runner(void *arg) {
    (void)arg;
    sigset_t alrm;   /* the timeout's SIGALRM goes to this thread only */
    sigemptyset(&alrm);
    sigaddset(&alrm, SIGALRM);
    pthread_sigmask(SIG_UNBLOCK, &alrm, NULL);
    stack_t ss = { .ss_sp = malloc(1 << 16), .ss_size = 1 << 16 };
    sigaltstack(&ss, NULL);
    char path[512], *line = NULL;
    size_t cap = 0;
    snprintf(path, sizeof path, "%s/trials.txt", dir);
    FILE *f = fopen(path, "r");
    if (!f) die("no %s", path);
    struct t { uint32_t fn, ms; int seed, npre; uint64_t a[16]; uint32_t *pre; } *ts = NULL;
    int nt = 0, capt = 0;
    while (getline(&line, &cap, f) > 0) {
        if (nt == capt) ts = realloc(ts, sizeof *ts * (capt = capt ? 2 * capt : 1024));
        struct t *t = &ts[nt];
        memset(t, 0, sizeof *t);
        int n, k;
        char *p = line;
        if (sscanf(p, "%" SCNx32 " %d %" SCNx32 " %d%n", &t->fn, &t->seed, &t->ms, &n, &k) != 4) continue;
        if (n > 16) continue;   /* the call thunks pass at most 16 (ZuneEmuTrials skips these) */
        p += k;
        for (int i = 0; i < n && i < 16; i++) {
            sscanf(p, " %" SCNx64 "%n", &t->a[i], &k);
            p += k;
        }
        char orig_end[64] = "";
        if (sscanf(p, " %63s %d%n", orig_end, &t->npre, &k) == 2) {
            p += k;
            if (t->npre > MAXPAGES) t->npre = MAXPAGES;
            t->pre = malloc(sizeof *t->pre * (t->npre + 1));
            for (int i = 0; i < t->npre; i++) {
                sscanf(p, " %" SCNx32 "%n", &t->pre[i], &k);
                p += k;
            }
        }
        if (!strncmp(orig_end, "timeout", 7)) continue;   /* the original never finished */
        nt++;
    }
    fclose(f);
    /* the child's progress, shared with this process: the trial it's in */
    volatile int *cur = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    int next = 0, children = 0;
    while (next < nt) {
        *cur = next;
        children++;
        pid_t pid = fork();
        if (pid < 0) die("fork failed");
        if (pid == 0) {
            for (int i = next; i < nt; i++) {
                *cur = i;
                mseed = ts[i].ms;
                trial(ts[i].fn, ts[i].seed, ts[i].a, ts[i].pre, ts[i].npre);
                if (i % 500 == 499) fprintf(stderr, "%d trials\n", i + 1);
            }
            *cur = nt;
            _exit(0);
        }
        /* A trial that hangs is killed. 60 s of wall time: under the translator a busy
         * machine has made a trivial first trial take over 20 s. */
        int st, last = -1;
        struct timespec since, now;
        clock_gettime(CLOCK_MONOTONIC, &since);
        while (waitpid(pid, &st, WNOHANG) == 0) {
            usleep(5000);
            clock_gettime(CLOCK_MONOTONIC, &now);
            if (*cur != last) { last = *cur; since = now; }
            else if (now.tv_sec - since.tv_sec > 60) {
                kill(pid, SIGKILL);
                waitpid(pid, &st, 0);
                break;
            }
        }
        if (WIFEXITED(st) && !WEXITSTATUS(st) && *cur == nt) break;
        int i = *cur;
        dprintf(outfd, "T %08x %d\nR crash:%d -\n", ts[i].fn, ts[i].seed,
                WIFSIGNALED(st) ? WTERMSIG(st) : 256 + WEXITSTATUS(st));
        next = i + 1;
    }
    fprintf(stderr, "%d trials, %d processes\n", nt, children);
    return NULL;
}

int main(int argc, char **argv) {
    if (argc < 2) die("usage: zt DIR");
    dir = argv[1];
    verbose = getenv("ZT_VERBOSE") ? atoi(getenv("ZT_VERBOSE")) : 0;
    /* A trial that crashes where on_signal can't run would otherwise get Android's crash
     * report (crash_dump), which takes minutes under translation. */
    prctl(PR_SET_DUMPABLE, 0);
    char path[512];
    snprintf(path, sizeof path, "%s/rebuilt.txt", dir);
    outfd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_APPEND, 0644);
    if (outfd < 0) die("can't write %s", path);
    log_lines = malloc(sizeof *log_lines * maxlog);
    load_image(dir);
    if (!map_fixed(STACK_LO, STACK_HI - STACK_LO, PROT_READ | PROT_WRITE)) die("stack range taken");
    if (!map_fixed(WIN_LO, HEAP_HI - WIN_LO, PROT_NONE)) die("window range taken");
    if (!map_fixed(KDATA, PAGE, PROT_NONE)) die("KData page taken");
    struct sigaction sa = {0};
    sa.sa_sigaction = on_signal;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_NODEFER;
    sigemptyset(&sa.sa_mask);
    for (int s = 1; s < 32; s++) if (s != SIGKILL && s != SIGSTOP && s != SIGCHLD) sigaction(s, &sa, NULL);
    sigset_t alrm;
    sigemptyset(&alrm);
    sigaddset(&alrm, SIGALRM);
    pthread_sigmask(SIG_BLOCK, &alrm, NULL);
    pthread_attr_t at;
    pthread_attr_init(&at);
    pthread_attr_setstack(&at, MEM(STACK_LO), STACK_HI - STACK_LO);
    pthread_t t;
    if (pthread_create(&t, &at, runner, NULL)) die("pthread_create failed");
    pthread_join(t, NULL);
    close(outfd);
    /* what else lives below 4 GB (the translator's memory), for reference */
    FILE *m = fopen("/proc/self/maps", "r");
    char line[512];
    snprintf(path, sizeof path, "%s/hostmaps.txt", dir);
    FILE *h = fopen(path, "w");
    while (m && h && fgets(line, sizeof line, m)) {
        unsigned long lo = strtoul(line, NULL, 16);
        if (lo < 0x100000000ul) fputs(line, h);
    }
    if (m) fclose(m);
    if (h) fclose(h);
    return 0;
}
