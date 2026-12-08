/* The device manager and services.exe, in-process (PLAN.md step 5).
 *
 * On the Zune, services.exe starts the services under HKLM\Services at boot, in the order
 * of their Order values: it loads Dll and calls XXX_Init(Context), XXX being the Prefix
 * value; a service whose Init returns 0 is unloaded. CreateFileW("XXXn:"), n being the
 * Index value, then calls XXX_Open(what Init returned, access, share mode) and hands out a
 * handle to what that returns; DeviceIoControl on the handle calls XXX_IOControl(open
 * context, code, in, in size, out, out size, &returned) and returns its result, with the
 * last error the service set; CloseHandle calls XXX_Close(open context). Caller and
 * service share one process here, so buffers pass as they are.
 *
 * The services are the ones whose DLL is in the build (z_exports). A service listed under
 * HKLM\Services but not built (znet_serv: network, omitted by design; the ones not yet
 * converted) gets a stand-in channel: it opens, and each request succeeds as a device call
 * with E_NOTIMPL as the service's answer, where the shell's protocol keeps it (offset 4
 * of the request buffer). gemstone's start-up needs ZNE0: to open and answer (request 6,
 * FUN_0007a04c, which reads only the device call's result). ZNE0:'s endpoints and ops,
 * for a Smart DJ mix of the phone's songs, are smartdj.c's. Driver channels outside
 * HKLM\Services (touch, display, battery: "ZTP1:", "DSP1:", "BAT1:") are drivers.c's.
 * zconfig_serv exports ZCO_Open and ZCO_Close at one address (both return 1).
 *
 * The services run in services.exe (process 0, zrun.c). A channel opened, used or closed
 * from another process runs there, on a thread of its own, with the caller's buffers as
 * they are (the heap, the stacks and the exes' images are shared memory) and the last
 * error the service set passed back. */
#include <dirent.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include "shim.h"

#define MAX_SERVICES 32
#define NO_ORDER 0xffffffffu
#define ERROR_OPEN_FAILED 110u
#define E_NOTIMPL 0x80004001u

/* What a stand-in answers besides E_NOTIMPL, to keep its callers going (docs/cut-line.md:
 * ZNE0: is a stub). The network service's notification subscription: request 82 puts an
 * event handle at offset 12 of the request, request 83 hands it back (zhud_serv
 * FUN_419d07e0 and FUN_419d07f4; gemstone asks the same). zhud_serv waits on that event
 * with its others, so a missing one makes every wait fail; here it is an event that is
 * never set: no network news. */
#define ZNE_SUBSCRIBE   82u
#define ZNE_UNSUBSCRIBE 83u
uint32_t shim_CreateEventW(uint32_t sa, uint32_t manual, uint32_t initial, uint32_t name);
/* smartdj.c: the endpoints, ops and Smart DJ mixes; 1 if it took the request, with the
 * HRESULT for offset 4 and the service's answer (0: the call succeeds; else it fails with
 * that as the last error, as znet_serv's ZNE_IOControl does). */
int z_net_request(uint32_t buf, uint32_t n, uint32_t *hr, uint32_t *answer);
int z_browser_request(uint32_t buf, uint32_t n);   /* browser.c: ZAM0:'s starts of ZIE.exe */

struct service {
    char key[64], prefix[8], dll[64];
    uint32_t index, order, context;
    uint32_t init, open, ioctl, close;       /* export addresses (0: not exported) */
    uint32_t hinit;                          /* what XXX_Init returned (0: not running) */
    int failed_told;
};

static struct service *services;             /* shared: MAX_SERVICES of them */
static int *nservices;

__attribute__((constructor)) static void init(void) {
    services = z_shalloc(MAX_SERVICES * sizeof *services);
    nservices = z_shalloc(sizeof *nservices);
}

struct device { struct service *s; uint32_t ctx; };

/* A call into services.exe: its arguments, its result and the last error it left. */
struct dcall { uint32_t a[8], error; struct device *d; };

static uint32_t in_services(uint32_t (*fn)(void *), struct dcall *c) {
    if (z_proc == 0)
        return fn(c);
    struct dcall *x = z_shalloc(sizeof *x);
    *x = *c;
    uint32_t r = z_call_in(0, fn, x);
    z_set_error(x->error);
    z_shfree(x);
    return r;
}

static uint32_t export(const struct service *s, const char *fn) {
    char name[32];
    snprintf(name, sizeof name, "%s_%s", s->prefix, fn);
    for (const struct z_export *e = z_exports; e->module; e++)
        if (!strcasecmp(e->module, s->dll) && !strcmp(e->name, name))
            return e->a;
    return 0;
}

static int by_order(const void *a, const void *b) {
    const struct service *x = a, *y = b;
    return x->order < y->order ? -1 : x->order > y->order;
}

void z_library_prepare(void), z_library_fill(void);   /* library.c */

/* The services' boot is done (their Init, then the library): zam_serv starts the shell
 * from a thread of its own during its Init, and the shell's first database queries in
 * the middle of the library's fill made the fill's later commands fail "not found"
 * (0x803a0002, after the shell's command 0x20). On the device the shell comes after
 * services.exe's boot, so CreateProcessW waits for it (process.c). (The failures were
 * zmedia_serv's record heap telling its index the wrong record had moved, fixed by
 * ZuneFixProtos' rule V: a shell started mid-fill now leaves the fill whole.) */
static int booted;
void z_wait_booted(void) {
    for (int i = 0; i < 300 && !__atomic_load_n(&booted, __ATOMIC_ACQUIRE); i++)
        usleep(100000);
}

void z_start_services(void) {
    z_library_prepare();
    char key[64], path[96], missing[512] = "";
    for (unsigned i = 0; *nservices < MAX_SERVICES && z_reg_subkey("Services", i, key, sizeof key); i++) {
        struct service *s = &services[*nservices];
        memset(s, 0, sizeof *s);
        snprintf(s->key, sizeof s->key, "%s", key);
        snprintf(path, sizeof path, "Services\\%s", key);
        if (!z_reg_string(path, "Prefix", s->prefix, sizeof s->prefix) || strlen(s->prefix) != 3
            || !z_reg_string(path, "Dll", s->dll, sizeof s->dll))
            continue;                        /* not a service with a channel */
        if (!z_reg_dword(path, "Order", &s->order))
            s->order = NO_ORDER;
        z_reg_dword(path, "Index", &s->index);
        z_reg_dword(path, "Context", &s->context);
        s->init = export(s, "Init");
        s->open = export(s, "Open");
        s->ioctl = export(s, "IOControl");
        s->close = export(s, "Close");
        (*nservices)++;
    }
    qsort(services, *nservices, sizeof services[0], by_order);
    for (int i = 0; i < *nservices; i++) {
        struct service *s = &services[i];
        if (!s->init) {
            size_t n = strlen(missing);
            snprintf(missing + n, sizeof missing - n, "%s%s (%s)", n ? ", " : "", s->prefix, s->dll);
            continue;
        }
        fprintf(stderr, "zrt: services: %s_Init(%u) in %s\n", s->prefix, s->context, s->dll);
        s->hinit = z_call(s->init)(s->context, 0u);
        fprintf(stderr, "zrt: services: %s_Init returned 0x%x%s\n", s->prefix, s->hinit,
                s->hinit ? "" : ": not running (services.exe would unload it)");
    }
    if (*missing)
        fprintf(stderr, "zrt: services: not in the build: %s\n", missing);
    z_library_fill();
    __atomic_store_n(&booted, 1, __ATOMIC_RELEASE);
    z_first_setup();
    z_start_taps();
}

static uint32_t close_here(void *p) {
    struct dcall *c = p;
    z_call(c->d->s->close)(c->d->ctx);
    c->error = shim_GetLastError();
    return 0;
}

static void device_close(void *p) {
    struct device *d = p;
    if (d->s->init && d->s->close) {
        struct dcall c = {.d = d};
        in_services(close_here, &c);
    }
    z_shfree(d);
}

static uint32_t open_here(void *p) {
    struct dcall *c = p;
    struct service *s = c->d->s;
    uint32_t ctx = s->open ? z_call(s->open)(s->hinit, c->a[0], c->a[1]) : s->hinit;
    c->error = shim_GetLastError();
    return ctx;
}

uint32_t z_open_device(const uint16_t *name, uint32_t access, uint32_t share) {
    struct service *s = 0;
    for (int i = 0; i < *nservices && !s; i++) {
        struct service *t = &services[i];
        int same = name[3] == '0' + t->index % 10;
        for (int j = 0; same && j < 3; j++)
            same = (name[j] | 0x20) == (t->prefix[j] | 0x20);
        if (same)
            s = t;
    }
    if (!s)
        return 0;
    if (!s->init) {                          /* not in the build: a stand-in */
        if (!s->failed_told++)
            fprintf(stderr, "zrt: CreateFileW(\"%s%u:\"): a stand-in (%s isn't in the build)\n", s->prefix, s->index,
                    s->dll);
        struct device *d = z_shalloc(sizeof *d);
        d->s = s;
        return z_handle(K_DEVICE, d, device_close);
    }
    if (!s->hinit) {
        if (!s->failed_told++)
            fprintf(stderr, "zrt: CreateFileW(\"%s%u:\"): the service didn't start (its Init returned 0)\n", s->prefix,
                    s->index);
        z_set_error(ERROR_FILE_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    }
    struct device probe = {s, 0};
    struct dcall c = {.a = {access, share}, .d = &probe};
    if (z_proc != 0)                         /* the device record goes to services.exe */
        c.d = z_shalloc(sizeof *c.d), *c.d = probe;
    uint32_t ctx = in_services(open_here, &c);
    if (c.d != &probe)
        z_shfree(c.d);
    if (!ctx) {
        z_set_error(ERROR_OPEN_FAILED);
        return INVALID_HANDLE_VALUE;
    }
    struct device *d = z_shalloc(sizeof *d);
    d->s = s;
    d->ctx = ctx;
    return z_handle(K_DEVICE, d, device_close);
}

/* The first requests, for bring-up: the shell's IPC buffers start with a 16-bit request
 * number, and the service puts its HRESULT at offset 4 (gemstone's FUN_0006fdac). */
static void trace(const struct service *s, uint32_t code, uint32_t buf, uint32_t n, uint32_t ok) {
    static int count;
    if (__atomic_fetch_add(&count, 1, __ATOMIC_RELAXED) >= 3000)
        return;
    uint32_t req = buf && n >= 2 ? ((uint16_t *)Z_MEM(buf))[0] : 0xffff;
    uint32_t hr = buf && n >= 8 ? U32(buf)[1] : 0;
    fprintf(stderr, "zrt: ioctl %s 0x%x request %u (%u bytes): %s, hr 0x%08x (%s)\n", s->prefix, code, req, n,
            ok ? "ok" : "failed", hr, z_proc_name(z_proc));
    const char *words = getenv("ZIOWORDS");  /* a prefix (ZME): its requests' words too, after the call */
    if (words && !strcmp(words, s->prefix) && buf) {
        fprintf(stderr, "zrt:   words");
        for (uint32_t i = 2; i < n / 4 && i < 12; i++)
            fprintf(stderr, " %08x", U32(buf)[i]);
        fprintf(stderr, "\n");
    }
    if ((!ok || (int32_t)hr < 0) && z_on_stop)
        z_on_stop();                         /* who asked: zrun.c prints the frames */
}

static uint32_t ioctl_here(void *p) {
    struct dcall *c = p;
    uint32_t r = z_call(c->d->s->ioctl)(c->d->ctx, c->a[0], c->a[1], c->a[2], c->a[3], c->a[4], c->a[5]);
    c->error = shim_GetLastError();
    return r;
}

uint32_t shim_DeviceIoControl(uint32_t h, uint32_t code, uint32_t in, uint32_t nin, uint32_t out, uint32_t nout,
                              uint32_t nret, uint32_t overlapped) {
    struct obj *o = z_hold(h, K_DEVICE);
    if (!o && (o = z_hold(h, K_DRIVER))) {   /* drivers.c */
        uint32_t r = z_driver_ioctl(z_data(o), code, in, nin, out, nout, nret);
        z_drop(o);
        return r;
    }
    if (!o) {
        if ((o = z_hold(h, K_FILE))) {       /* a file: no driver behind it */
            z_drop(o);
            z_set_error(ERROR_NOT_SUPPORTED);
        }
        if (nret)
            U32(nret)[0] = 0;
        return 0;
    }
    struct device *d = z_data(o);
    uint32_t r = 0, answer = 0;
    if (!d->s->init) {                       /* a stand-in: "not implemented" */
        uint32_t buf = in ? in : out, n = in ? nin : nout;
        uint32_t req = buf && n >= 2 ? ((uint16_t *)Z_MEM(buf))[0] : 0xffff, hr = E_NOTIMPL;
        int zne = !strcmp(d->s->prefix, "ZNE");
        if (zne && req == ZNE_SUBSCRIBE && n >= 16) {
            U32(buf)[3] = shim_CreateEventW(0, 1, 0, 0);
            hr = 0;
        } else if (zne && req == ZNE_UNSUBSCRIBE)
            hr = 0;
        else if (zne)
            z_net_request(buf, n, &hr, &answer);
        if (buf && n >= 8)
            U32(buf)[1] = hr;
        if (nret)
            U32(nret)[0] = 0;
        r = !answer;
    } else if (!strcmp(d->s->prefix, "ZAM") && z_browser_request(in ? in : out, in ? nin : nout)) {
        if (nret)
            U32(nret)[0] = 0;
        r = 1;
    } else if (d->s->ioctl) {
        struct dcall c = {.a = {code, in, nin, out, nout, nret}, .d = d};
        r = in_services(ioctl_here, &c);
    } else
        z_set_error(ERROR_NOT_SUPPORTED);
    trace(d->s, code, in ? in : out, in ? nin : nout, r);
    z_drop(o);
    if (answer)
        z_set_error(answer);
    return r;
}

/* ---- the service's side: its caller's buffers and process ---- */

/* WinCE 6 copies or maps a caller's buffer into the service's process; one process here,
 * so the caller's pointer is the service's. HRESULTs. */
#define E_INVALIDARG 0x80070057u

uint32_t shim_CeOpenCallerBuffer(uint32_t dest, uint32_t src, uint32_t size, uint32_t descriptor, uint32_t duplicate) {
    if (!dest)
        return E_INVALIDARG;
    U32(dest)[0] = src;
    return 0;
}

uint32_t shim_CeCloseCallerBuffer(uint32_t dest, uint32_t src, uint32_t size, uint32_t descriptor) { return 0; }

uint32_t shim_CeAllocAsynchronousBuffer(uint32_t dest, uint32_t src, uint32_t size, uint32_t descriptor) {
    if (!dest)
        return E_INVALIDARG;
    U32(dest)[0] = src;
    return 0;
}

uint32_t shim_CeFreeAsynchronousBuffer(uint32_t dest, uint32_t src, uint32_t size, uint32_t descriptor) { return 0; }

uint32_t shim_GetCallerProcess(void) { return CURRENT_PROCESS; }
uint32_t shim_GetCallerVMProcessId(void) { return z_process_id(); }

/* ---- device notifications ---- */

/* The "file system mounted" class, {8C77EDE8-47B9-45AE-8BC9-86E7B8D00EDD}: zconfig_serv's
 * ZCO_Init waits up to 30 s for the volumes in HKLM\Software\Microsoft\Zune\Directories
 * (\Flash and \Flash2) to be announced. Each folder at the root but Windows (the ROM) is a
 * mounted volume here. A message is DEVDETAIL: {GUID, dwReserved, fAttached, cbName (bytes,
 * with the 0), szName} with the name as zconfig_serv compares it, without a backslash. */
static const uint32_t FSD_MOUNT[4] = {0x8c77ede8u, 0x45ae47b9u, 0xe786c98bu, 0xdd0ed0b8u};

uint32_t shim_RequestDeviceNotifications(uint32_t guid, uint32_t queue, uint32_t all) {
    static const uint16_t top[] = {'\\', 0};
    char root[Z_PATH_MAX];
    if (!guid || !queue) {
        z_set_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (all && !memcmp(Z_MEM(guid), FSD_MOUNT, 16) && z_host_path(top, root) > 0) {
        DIR *d = opendir(root);
        struct dirent *e;
        while (d && (e = readdir(d))) {
            size_t n = strlen(e->d_name);
            if (e->d_type != DT_DIR || e->d_name[0] == '.' || !strcasecmp(e->d_name, "Windows") || n > 255)
                continue;
            uint32_t m[7 + 128] = {0};
            memcpy(m, FSD_MOUNT, 16);
            m[5] = 1;                        /* attached */
            m[6] = 2 * (n + 1);
            uint16_t *w = (uint16_t *)&m[7];
            for (size_t i = 0; i < n; i++)
                w[i] = (uint8_t)e->d_name[i];
            if (z_post(queue, m, 28 + 2 * (n + 1)))
                fprintf(stderr, "zrt: device notifications: volume \"%s\" mounted\n", e->d_name);
        }
        if (d)
            closedir(d);
    }
    return z_handle(K_NOTIFY, 0, 0);
}

uint32_t shim_StopDeviceNotifications(uint32_t h) { return shim_CloseHandle(h); }
