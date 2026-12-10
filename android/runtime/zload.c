/* zload: the region the firmware sees, and loading the slice into it (zrt.h, docs/arena.md).
 *
 * Each module's image comes from DIR/image.txt ("start size offset prot" per block: the
 * PE headers and each section, w for writable sections, r for the rest) and DIR/image.bin,
 * both written by tools/zlink.py with the import slots already filled. The whole image
 * range of each module is mapped, the blocks copied in, and the read-only ones protected:
 * a stray write into code or constants faults instead of passing silently.
 *
 * WinCE processes (zrun.c): services.exe and each exe in the build run as OS processes of
 * their own, forked from zrun before any thread starts, so each has its own copy of every
 * DLL's data, as on WinCE (gemstone and zhud_serv in services.exe each have their xuidll
 * and zd3d). Everything else is mapped shared: the exes' images (one process runs each),
 * the stacks, the heap, and the shim's own state (z_shalloc: kernel objects, windows, the
 * registry), so a handle, a name or a pointer to the heap or a stack means the same in
 * every process, and services can read the buffers a caller passes them. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>
#include <unistd.h>
#include "zrt.h"

static void *map_fixed(uint32_t a, uint32_t n, int prot, int shared) {
    void *p = mmap(Z_MEM(a), n, prot, (shared ? MAP_SHARED : MAP_PRIVATE) | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED_NOREPLACE,
                   -1, 0);
    return p == MAP_FAILED || p != Z_MEM(a) ? NULL : p;
}

static uint32_t page_up(uint32_t a) { return (a + Z_PAGE - 1) & ~(Z_PAGE - 1); }

/* The firmware's own data changed for the phone, each change checked against the words
 * it replaces (a different build is left alone, with a log line). */
static void change(const char *module, uint32_t at, const uint32_t *was, size_t nwas, const uint32_t *now,
                   size_t nnow, const char *what) {
    const struct z_mod *m = z_module(at);
    if (!m || strcmp(m->name, module))
        return;
    if (memcmp(Z_MEM(at), was, nwas * 4)) {
        fprintf(stderr, "zrun: tailor: %s's %s isn't the one expected; left whole\n", module, what);
        return;
    }
    memcpy(Z_MEM(at), now, nnow * 4);
}

#define CHANGE(module, at, was, now, what) change(module, at, was, sizeof was / 4, now, sizeof now / 4, what)

/* Settings shows only Language and About: the settings list's top page is gemstone's item
 * table at 0x168f0 (FUN_0005c394's page 1: a title string, then items of 4 words, kind,
 * page, string and flags, up to a kind of -1; FUN_0005d23c reads them in order, and
 * FUN_0005d2cc leaves out those with flag 2 when there's a locale). Seen drawn in this
 * order: wireless, display, music, radio, clock, screen lock, internet, keyboard,
 * language (kind 0x52, string 0x7eb) and about (page 12). The rest set up a Zune's own
 * hardware (its radio, its Wi-Fi, its lock), which the phone has its own settings for.
 *
 * No lock screen (1021): zhud_serv's HUD opens its scenes by number from the table at
 * 0x419b1988 (FUN_419b9a50: 20 entries of {number, scene name, class}, the scene
 * gem://NAME.xur), and the lock screen (the clock dragged up to unlock,
 * HudScreenLockScene) is number 0x10, "ScreenLock". Its one maker, FUN_419cce0c, is what
 * ScreenLockRootScene does at start, when the screen comes back on, on two buttons and
 * on the HUD request 0xd. With the entry's number changed to one nothing asks for, that
 * lookup fails (E_INVALIDARG, which the callers pass back without opening anything), so
 * the lock screen never opens; asked whether it is up (request 0x10), the root answers
 * as it does with none (FUN_419ccfd0). The lock screen's own work goes with it: a 12 s
 * screen timeout while it shows, the clock, and its drag down to turn the screen off.
 *
 * No Radio, Social or Internet on the main menu (1022): the menu's items are gemstone's
 * records of 7 words at 0x96d1c-0x96e4f (string, action, ..., flags at +0x14), which
 * FUN_0006105c adds in order: Music, Videos, Pictures, Radio, Marketplace, Social,
 * Podcasts, Audiobooks, Internet, Apps, Settings, some only when there are any. FUN_00060f04
 * leaves out an item without flag 1 (2 in the list's mode 3; with flag 4 it is the
 * extras list's), so those three get flags 0. The strings are strings.gem's (the first
 * table, 1-based: 0x246 Radio, 0x248 Social, 0x23f Internet).
 *
 * Podcasts and Audiobooks always (1053): their records are added only when the library
 * has some (FUN_000762dc(0xf) and (0xb4), its count of a query), so their records go into
 * places FUN_0006105c always adds, which 1022 emptied: Podcasts' into Radio's, Audiobooks'
 * into Social's (the order: Music, Videos, Pictures, Radio, then Social), and their own get
 * flags 0; Internet's, the last always added before Settings, is Display's (1060, below). The
 * menu copies a record into its list (FUN_00060db8, 0x1c bytes), and nothing else reads
 * them, so a record's place is only its turn in the order.
 *
 * About for Settings (1054): the last item opens Settings' About > Zune page straight
 * away. That page is scene 0x56 ("Setting_About", GemSettingAboutScene; the scene table's
 * {number, name, class} at 0x13270), which the settings list opens with a pointer to its
 * item's third word (FUN_0005ced4: OpenSceneGlobal(kind, item + 2); the About page's items
 * at 0x1628c, Zune's first: {0x56, 0, 0x816, 1}). No gemstone function opens it that way,
 * so the record's action is about() below, at a made-up address (z_mod_tailor), and its
 * string About's (0x1b8, the About page's title). about() opens the settings list at its
 * About page first (scene 0x50 with a pointer to 12, the settings page's About item + 1
 * after the change above), then the Zune page over it: the menu's item flies to the About
 * page's title as it did to Settings', and back goes to the main menu (below). (Opened
 * straight from the menu, the Zune page kept the flying "about" where the item had been,
 * mid-screen; this way it shows without its big "ZUNE", which the list's tap brings.) */
#define Z_TAILOR_LO 0xf6200000u              /* above dshow.c's methods (shim.h) */
/* Back from the Zune page went to the About list, not the main menu (1064). Once both pages
 * are still (xuidll XuiSceneIsInTransition 0x41831f1c), z_tailor_frame() points the Zune
 * page's back at the menu and drops the list, as xuidll's own XuiSceneNavigateBack does for
 * the scenes it skips: FUN_41838230 asks a scene for its back scene, FUN_41830cec sets it.
 * The page that's on top is the navigator's (UI__Navigator__Instance 0x97300) at +0x70. */
static uint32_t about_top, about_list;
static uint32_t on_top(void) {
    uint32_t nav = *(uint32_t *)Z_MEM(0x97300);
    return nav ? *(uint32_t *)Z_MEM(nav + 0x70) : 0;
}
static uint32_t about(void) {
    uint32_t r = z_call(0x1c284)(0x50, 0x16908);   /* UI__Navigator__OpenSceneGlobal: the About page */
    if ((int32_t)r >= 0)
        r = z_call(0x1c284)(0x56, 0x16294);   /* and its Zune page: Zune's item + 2 */
    if ((int32_t)r >= 0 && (about_top = on_top()))
        about_list = z_call(0x41838230u)(about_top);
    return r;
}
void z_tailor_frame(void) {
    if (!about_top)
        return;
    if (on_top() != about_top || !about_list) {   /* gone back, or elsewhere, before it settled */
        about_top = about_list = 0;
        return;
    }
    if (z_call(0x41831f1cu)(about_top) || z_call(0x41831f1cu)(about_list))
        return;
    uint32_t menu = z_call(0x41838230u)(about_list);
    if (menu) {
        z_call(0x41830cecu)(about_top, menu);
        z_call(0x41830cecu)(about_list, 0);
        z_call(0x41828e7cu)(about_list);          /* XuiDestroyObject */
        fprintf(stderr, "zrt: tailor: about: back goes to the main menu\n");
    }
    about_top = about_list = 0;
}
/* display (1060): the main menu's item for the scale. It asks the host app, through the line
 * web links take ($ZOPEN, android/shim/browser.c), to show its pop-up with the slider; the app
 * keeps the scale and starts the firmware again at it ($ZWIDTH, Firmware.kt). */
static uint32_t display(void) {
    const char *f = getenv("ZOPEN");
    int fd = f ? open(f, O_WRONLY | O_CREAT | O_TRUNC, 0600) : -1;
    if (fd >= 0) {
        if (write(fd, "zune:display\n", 13) < 0)
            fprintf(stderr, "zrt: tailor: the display pop-up not asked for\n");
        close(fd);
    }
    fprintf(stderr, "zrt: tailor: display: the scale pop-up asked for%s\n", fd >= 0 ? "" : " (no ZOPEN)");
    return 0;
}
static const struct z_ent tailor_tab[] = {{Z_TAILOR_LO, (z_fn *)about}, {Z_TAILOR_LO + 4, (z_fn *)display}};
const struct z_mod z_mod_tailor = {"tailor", Z_TAILOR_LO, Z_TAILOR_LO + 16, 0, tailor_tab, 2, 0};

static void tailor(void) {
    static const uint32_t settings_was[] = {
        0x50, 2, 0, 0, 0x50, 4, 0, 1, 0x50, 6, 0, 0, 0x50, 7, 0, 0, 0x50, 8, 0, 0,
        0x51, 9, 0, 0, 0x50, 0xa, 0, 0, 0x50, 0xb, 0, 2, 0x52, 0, 0x7eb, 1, 0x50, 0xc, 0, 1,
        0xffffffffu};
    static const uint32_t settings_now[] = {0x52, 0, 0x7eb, 1, 0x50, 0xc, 0, 1, 0xffffffffu};
    CHANGE("gemstone.exe", 0x168f4, settings_was, settings_now, "settings page");
    static const uint32_t lock_was[] = {0x10, 0x419b1688, 0};   /* 0x10, L"ScreenLock", no class */
    static const uint32_t lock_now[] = {0xffffffffu};
    CHANGE("zhud_serv.dll", 0x419b1a3c, lock_was, lock_now, "lock screen's scene");
    static const uint32_t radio_was[] = {0x246, 0x60494, 0xffffffffu, 0, 0, 3, 0};
    static const uint32_t radio_now[] = {0x246, 0x60494, 0xffffffffu, 0, 0, 0, 0};
    (void)radio_now;
    static const uint32_t podcasts_was[] = {0x245, 0x60610, 5, 0x97350, 0x7ff, 0xb, 0};
    static const uint32_t podcasts_now[] = {0x245, 0x60610, 5, 0x97350, 0x7ff, 0, 0};
    static const uint32_t books_was[] = {0x23e, 0x60634, 0xffffffffu, 0, 0, 9, 0};
    static const uint32_t books_now[] = {0x23e, 0x60634, 0xffffffffu, 0, 0, 0, 0};
    static const uint32_t social_was[] = {0x248, 0x60488, 6, 0x9735c, 0x800, 1, 0};
    static const uint32_t internet_was[] = {0x23f, 0x606b4, 0xffffffffu, 0, 0, 1, 0};
    static const uint32_t display_now[] = {0x1eb, Z_TAILOR_LO + 4, 0xffffffffu, 0, 0, 9, 0};   /* "Display" */
    CHANGE("gemstone.exe", 0x96d8c, radio_was, podcasts_was, "main menu's Radio (now Podcasts)");
    CHANGE("gemstone.exe", 0x96d70, social_was, books_was, "main menu's Social (now Audiobooks)");
    CHANGE("gemstone.exe", 0x96de0, podcasts_was, podcasts_now, "main menu's Podcasts");
    CHANGE("gemstone.exe", 0x96dfc, books_was, books_now, "main menu's Audiobooks");
    CHANGE("gemstone.exe", 0x96e18, internet_was, display_now, "main menu's Internet (now Display, 1060)");
    static const uint32_t settings_item_was[] = {0x247, 0x6069c, 0xffffffffu, 0, 0, 9, 0};
    static const uint32_t settings_item_now[] = {0x1b8, Z_TAILOR_LO, 0xffffffffu, 0, 0, 9, 0};
    CHANGE("gemstone.exe", 0x96e34, settings_item_was, settings_item_now, "main menu's Settings (now About)");
}

int z_load(const char *dir) {
    for (const struct z_mod *const *m = z_mods; *m; m++) {
        if ((*m)->lo >= Z_SHIM_LO)
            continue;
        if (!map_fixed((*m)->lo, page_up((*m)->hi) - (*m)->lo, PROT_READ | PROT_WRITE, !(*m)->dll)) {
            fprintf(stderr, "zrun: %s %08x-%08x: address range taken\n", (*m)->name, (*m)->lo, (*m)->hi);
            return -1;
        }
    }
    if (!map_fixed(Z_STACKS_LO, Z_STACKS_HI - Z_STACKS_LO, PROT_READ | PROT_WRITE, 1)) {
        fprintf(stderr, "zrun: stacks %08x-%08x: address range taken\n", Z_STACKS_LO, Z_STACKS_HI);
        return -1;
    }
    if (!map_fixed(Z_HEAP_LO, Z_HEAP_HI - Z_HEAP_LO, PROT_READ | PROT_WRITE, 1)) {
        fprintf(stderr, "zrun: heap %08x-%08x: address range taken\n", Z_HEAP_LO, Z_HEAP_HI);
        return -1;
    }
    char path[512], line[256];
    snprintf(path, sizeof path, "%s/image.bin", dir);
    FILE *bin = fopen(path, "rb");
    snprintf(path, sizeof path, "%s/image.txt", dir);
    FILE *txt = fopen(path, "r");
    if (!bin || !txt) {
        fprintf(stderr, "zrun: no %s/image.txt or image.bin (tools/zlink.py writes them)\n", dir);
        return -1;
    }
    struct { uint32_t a, n; } ro[64];
    int nro = 0, nblocks = 0;
    while (fgets(line, sizeof line, txt)) {
        uint32_t a, n;
        uint64_t off;
        char prot;
        if (sscanf(line, "%" SCNx32 " %" SCNx32 " %" SCNx64 " %c", &a, &n, &off, &prot) != 4)
            continue;
        const struct z_mod *m = z_module(a);
        if (!m || a + n > m->hi) {
            fprintf(stderr, "zrun: block %08x+%x lies outside every module\n", a, n);
            return -1;
        }
        if (fseek(bin, (long)off, SEEK_SET) || fread(Z_MEM(a), 1, n, bin) != n) {
            fprintf(stderr, "zrun: short image.bin at %" PRIx64 "\n", off);
            return -1;
        }
        if (prot == 'r' && nro < 64)
            ro[nro].a = a, ro[nro++].n = n;
        nblocks++;
    }
    fclose(bin);
    fclose(txt);
    tailor();
    for (int i = 0; i < nro; i++)
        mprotect(Z_MEM(ro[i].a), page_up(ro[i].n), PROT_READ);
    fprintf(stderr, "zrun: loaded %d blocks (%d read-only)\n", nblocks, nro);
    return 0;
}

/* ---- heaps: free lists by size up to 4 KB, first fit above, a bump pointer behind ----
 * Two of them, both in shared memory with a process-shared lock: the region heap the
 * firmware gets (z_alloc) and the shim's (z_shalloc), outside the region. Each block has
 * a 16-byte header: its size (header included), the size asked for, and a tag telling a
 * live block from a free one, so a bad or double free stops with its address; a free
 * block keeps the next free one in its first 8 bytes. Nothing is merged yet. */

#define HDR 16u
#define LIVE 0x5a4c4956u
#define FREE 0x5a465245u
#define SMALL 4096u
struct hdr { uint32_t size, asked, tag, pad; };
struct heap {
    pthread_mutex_t lock;
    uintptr_t lo, hi, bump, small[SMALL / 16 + 1], large;
};

static struct hdr *H(uintptr_t block) { return (struct hdr *)block; }
static uintptr_t *NEXT(uintptr_t block) { return (uintptr_t *)(block + HDR); }

static uintptr_t heap_alloc(struct heap *h, size_t n) {
    size_t size = (n < 16 ? 16 : (n + 15) & ~(size_t)15) + HDR;
    uintptr_t block = 0;
    if (n > h->hi - h->lo)
        return 0;
    pthread_mutex_lock(&h->lock);
    if (size <= SMALL && h->small[size / 16]) {
        block = h->small[size / 16];
        h->small[size / 16] = *NEXT(block);
    } else if (size > SMALL) {
        for (uintptr_t *link = &h->large; *link; link = NEXT(*link)) {
            if (H(*link)->size < size)
                continue;
            block = *link;
            *link = *NEXT(block);
            break;
        }
    }
    if (!block && h->bump + size <= h->hi) {
        block = h->bump;
        h->bump += size;
        H(block)->size = (uint32_t)size;
    }
    pthread_mutex_unlock(&h->lock);
    if (!block)
        return 0;
    H(block)->asked = (uint32_t)n;
    H(block)->tag = LIVE;
    return block + HDR;
}

static uintptr_t live(struct heap *h, uintptr_t p, const char *what) {
    uintptr_t block = p - HDR;
    if (p < h->lo + HDR || p >= h->hi || (p & 15))
        z_stop("%s of 0x%08" PRIxPTR ": not a heap address", what, p);
    if (H(block)->tag != LIVE)
        z_stop("%s of 0x%08" PRIxPTR ": %s", what, p, H(block)->tag == FREE ? "already freed" : "not a heap block");
    return block;
}

static void heap_free(struct heap *h, uintptr_t p) {
    uintptr_t block = live(h, p, "free");
    pthread_mutex_lock(&h->lock);
    H(block)->tag = FREE;
    uintptr_t *list = H(block)->size <= SMALL ? &h->small[H(block)->size / 16] : &h->large;
    *NEXT(block) = *list;
    *list = block;
    pthread_mutex_unlock(&h->lock);
}

/* ---- the shared state: a region every process maps, made before the first fork ---- */

#define SHARED_SIZE (256u << 20)             /* reserved, not committed */
#define MAX_PROCS 8

struct call {
    struct call *next;
    uint32_t (*fn)(void *);
    void *arg;
    uint32_t result;
    int done;
};

static struct shared {
    struct heap firmware, shim;
    uint32_t next_stack;
    pthread_mutex_t lock;                    /* the processes' mailboxes */
    pthread_cond_t cond;
    int nprocs;
    struct { int pid; char name[32]; struct call *head; } procs[MAX_PROCS];
} *S;

int z_proc;

void z_shared_mutex(pthread_mutex_t *m) {
    pthread_mutexattr_t a;
    pthread_mutexattr_init(&a);
    pthread_mutexattr_setpshared(&a, PTHREAD_PROCESS_SHARED);
    pthread_mutex_init(m, &a);
    pthread_mutexattr_destroy(&a);
}

void z_shared_cond(pthread_cond_t *c) {
    pthread_condattr_t a;
    pthread_condattr_init(&a);
    pthread_condattr_setpshared(&a, PTHREAD_PROCESS_SHARED);
    pthread_condattr_setclock(&a, CLOCK_MONOTONIC);
    pthread_cond_init(c, &a);
    pthread_condattr_destroy(&a);
}

/* Made on first use: the shim's constructors ask for their state before main runs, so
 * before zrun forks. */
static struct shared *shared(void) {
    if (S)
        return S;
    uint8_t *base = mmap(NULL, SHARED_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (base == MAP_FAILED) {
        fprintf(stderr, "zrun: no shared memory (%d)\n", errno);
        abort();
    }
    S = (struct shared *)base;
    fprintf(stderr, "zrun: shared memory at %p\n", (void *)base);
    uintptr_t top = ((uintptr_t)(S + 1) + 15) & ~(uintptr_t)15;
    z_shared_mutex(&S->shim.lock);
    S->shim.lo = S->shim.bump = top;
    S->shim.hi = (uintptr_t)base + SHARED_SIZE;
    z_shared_mutex(&S->firmware.lock);
    S->firmware.lo = S->firmware.bump = Z_HEAP_LO;
    S->firmware.hi = Z_HEAP_HI;
    S->next_stack = Z_STACKS_HI;
    z_shared_mutex(&S->lock);
    z_shared_cond(&S->cond);
    S->nprocs = 1;
    snprintf(S->procs[0].name, sizeof S->procs[0].name, "services.exe");
    S->procs[0].pid = getpid();
    return S;
}

void *z_shalloc(size_t n) {
    void *p = (void *)heap_alloc(&shared()->shim, n);
    if (!p)
        z_stop("shared memory: out of room for %zu bytes", n);
    memset(p, 0, n);
    return p;
}

void z_shfree(void *p) {
    if (p)
        heap_free(&shared()->shim, (uintptr_t)p);
}

/* ---- the region heap ---- */

uint32_t z_alloc(uint32_t n) { return (uint32_t)heap_alloc(&shared()->firmware, n); }

uint32_t z_calloc(uint32_t n) {
    uint32_t p = z_alloc(n);
    if (p)
        memset(Z_MEM(p), 0, n);
    return p;
}

void z_free(uint32_t p) {
    if (p)
        heap_free(&shared()->firmware, p);
}

uint32_t z_size(uint32_t p) { return H(live(&shared()->firmware, p, "size"))->asked; }

uint32_t z_realloc(uint32_t p, uint32_t n) {
    if (!p)
        return z_alloc(n);
    uintptr_t block = live(&shared()->firmware, p, "realloc");
    if (H(block)->size - HDR >= n) {
        H(block)->asked = n;
        return p;
    }
    uint32_t q = z_alloc(n);
    if (q) {
        memcpy(Z_MEM(q), Z_MEM(p), H(block)->asked);
        z_free(p);
    }
    return q;
}

/* ---- threads: stacks in the region, so a local's address fits a 4-byte slot ---- */

int z_thread(void *(*fn)(void *), void *arg, uint64_t *thread) {
    uint32_t top = __atomic_fetch_sub(&shared()->next_stack, Z_STACK, __ATOMIC_RELAXED);
    if (top - Z_STACK < Z_STACKS_LO)
        return EAGAIN;
    uint32_t base = top - Z_STACK;
    mprotect(Z_MEM(base), Z_PAGE, PROT_NONE);     /* a guard page: an overflow faults */
    pthread_attr_t at;
    pthread_attr_init(&at);
    pthread_attr_setstack(&at, Z_MEM(base + Z_PAGE), Z_STACK - Z_PAGE);
    pthread_t t;
    int e = pthread_create(&t, &at, fn, arg);
    pthread_attr_destroy(&at);
    if (!e)
        *thread = (uint64_t)t;
    return e;
}

int z_join(uint64_t thread) { return pthread_join((pthread_t)thread, NULL); }

/* ---- processes: each has a mailbox of calls other processes want run in it (z_call_in),
 * served by worker threads ---- */

int z_proc_add(const char *name) {
    struct shared *s = shared();
    if (s->nprocs == MAX_PROCS)
        return -1;
    snprintf(s->procs[s->nprocs].name, sizeof s->procs[0].name, "%s", name);
    return s->nprocs++;
}

int z_proc_of(const char *name) {
    struct shared *s = shared();
    for (int i = 0; i < s->nprocs; i++)
        if (!strcasecmp(s->procs[i].name, name))
            return i;
    return -1;
}

const char *z_proc_name(int p) { return p >= 0 && p < shared()->nprocs ? S->procs[p].name : "?"; }
int z_proc_pid(int p) { return p >= 0 && p < shared()->nprocs ? S->procs[p].pid : 0; }

/* Workers: threads of this process (with region stacks: calls run firmware code) that
 * take calls off its mailbox. One always waits: a worker taking a call when no other is
 * idle starts another first, so a call can make calls of its own. */
static int idle;                             /* this process's waiting workers (S->lock) */

static void *worker(void *unused);

static void more_workers(void) {
    uint64_t t;
    if (z_thread(worker, 0, &t))
        z_stop("%s: no thread for calls from other processes", S->procs[z_proc].name);
    pthread_detach((pthread_t)t);
}

static void *worker(void *unused) {
    (void)unused;
    pthread_mutex_lock(&S->lock);
    for (;;) {
        struct call *c = S->procs[z_proc].head;
        if (!c) {
            idle++;
            pthread_cond_wait(&S->cond, &S->lock);
            idle--;
            continue;
        }
        S->procs[z_proc].head = c->next;
        int spare = idle > 0;
        pthread_mutex_unlock(&S->lock);
        if (!spare)
            more_workers();
        uint32_t r = c->fn(c->arg);
        pthread_mutex_lock(&S->lock);
        c->result = r;
        c->done = 1;
        pthread_cond_broadcast(&S->cond);
    }
    return 0;
}

void z_proc_enter(int p) {
    shared();
    z_proc = p;
    S->procs[p].pid = getpid();
    more_workers();
}

uint32_t z_call_in(int p, uint32_t (*fn)(void *), void *arg) {
    if (p == z_proc)
        return fn(arg);
    struct call *c = z_shalloc(sizeof *c);
    c->fn = fn;
    c->arg = arg;
    pthread_mutex_lock(&S->lock);
    struct call **tail = &S->procs[p].head;
    while (*tail)
        tail = &(*tail)->next;
    *tail = c;
    pthread_cond_broadcast(&S->cond);
    while (!c->done)
        pthread_cond_wait(&S->cond, &S->lock);
    pthread_mutex_unlock(&S->lock);
    uint32_t r = c->result;
    z_shfree(c);
    return r;
}
