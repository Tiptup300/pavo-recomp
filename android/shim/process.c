/* Modules and processes: module handles are image addresses (as on WinCE), a module's
 * file is \Windows\<name>, and TerminateProcess on the current process ends the run. */
#include <ctype.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include "shim.h"

static const struct z_mod *exe(void) {
    for (const struct z_mod *const *m = z_mods; *m; m++)
        if (!(*m)->dll)
            return *m;
    return 0;
}

uint32_t shim_GetModuleFileNameW(uint32_t module, uint32_t buf, uint32_t n) {
    const struct z_mod *m = module ? z_module(module) : exe();
    char path[96];
    if (!m || (module && m->lo != module)) {
        z_set_error(ERROR_MOD_NOT_FOUND);
        return 0;
    }
    uint32_t len = (uint32_t)snprintf(path, sizeof path, "\\Windows\\%s", m->name), i;
    if (!n) {
        z_set_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    for (i = 0; i < len && i < n - 1; i++)
        W16(buf)[i] = (uint8_t)path[i];
    W16(buf)[i] = 0;
    if (i < len) {
        z_set_error(ERROR_INSUFFICIENT_BUFFER);
        return n;
    }
    return len;
}

/* A name matches a module with or without its folder and, for a DLL, its extension. */
uint32_t shim_GetModuleHandleW(uint32_t name) {
    if (!name)
        return exe() ? exe()->lo : 0;
    const uint16_t *s = W16(name), *base = s;
    for (const uint16_t *p = s; *p; p++)
        if (*p == '\\' || *p == '/')
            base = p + 1;
    for (const struct z_mod *const *m = z_mods; *m; m++) {
        const char *t = (*m)->name;
        uint32_t i = 0;
        while (base[i] && t[i] && base[i] < 0x80 && tolower(base[i]) == tolower((uint8_t)t[i]))
            i++;
        if (!base[i] && (!t[i] || ((*m)->dll && !strcasecmp(t + i, ".dll"))))
            return (*m)->lo;
    }
    z_set_error(ERROR_MOD_NOT_FOUND);
    return 0;
}

/* LoadLibraryW and LoadLibraryExW: a module of the build is already loaded (its DllMain
 * has run in this process, zrun.c's attach); any other isn't there. */
uint32_t shim_LoadLibraryW(uint32_t name) {
    uint32_t h = name ? shim_GetModuleHandleW(name) : 0;
    if (!h && name) {
        char s[128];
        uint32_t i = 0;
        for (; W16(name)[i] && i < sizeof s - 1; i++)
            s[i] = W16(name)[i] < 0x80 ? (char)W16(name)[i] : '?';
        s[i] = 0;
        fprintf(stderr, "zrt: LoadLibraryW(\"%s\"): not in the build\n", s);
    }
    return h;
}

uint32_t shim_LoadLibraryExW(uint32_t name, uint32_t file, uint32_t flags) { return shim_LoadLibraryW(name); }

/* Modules of the build stay loaded for the whole run. */
uint32_t shim_FreeLibrary(uint32_t module) { return 1; }

static const struct z_mod *mod_at(uint32_t h) {
    for (const struct z_mod *const *m = z_mods; *m; m++)
        if ((*m)->lo == h)
            return *m;
    return 0;
}

/* An export by name, from the module's PE export table (z_exports); no ordinals. */
uint32_t shim_GetProcAddressW(uint32_t module, uint32_t name) {
    const struct z_mod *m = mod_at(module);
    if (m && name >= 0x10000)
        for (const struct z_export *e = z_exports; e->module; e++) {
            if (strcmp(e->module, m->name))
                continue;
            const uint16_t *w = W16(name);
            uint32_t i = 0;
            while (w[i] && w[i] == (uint8_t)e->name[i])
                i++;
            if (!w[i] && !e->name[i])
                return e->a;
        }
    z_set_error(ERROR_PROC_NOT_FOUND);
    return 0;
}

/* WinCE's KernelIoControl: the OEM's HAL calls. 0x1011020 fills the firmware version
 * (0x6c bytes): gemstone's About text (strings.gem, "%1!d!.%2!d! (%3!d!%4!s!)%5!s!%6!s!
 * \r\nBootloader %7!d!.%8!d! (%9!d!%10!s!)", built in FUN_0005a964 from words 1-4
 * and 9-12) gives words 1-3 as major, minor and build, 4 a QFE (".%d" when not 0),
 * 9-12 the bootloader's. This firmware is 4.5 build 109 (PLAN.md); the bootloader's
 * version isn't known, so it stays 0. zam_serv keeps the record in Flash\zver.dat. */
uint32_t shim_KernelIoControl(uint32_t code, uint32_t in, uint32_t nin, uint32_t out, uint32_t nout, uint32_t ret) {
    if (code == 0x1011020 && out && nout >= 0x6c) {
        uint32_t *v = U32(out);
        memset(v + 1, 0, 0x68);
        v[1] = 4, v[2] = 5, v[3] = 109;
        if (ret)
            U32(ret)[0] = 0x6c;
        return 1;
    }
    fprintf(stderr, "zrt: KernelIoControl(0x%x): not supported\n", code);
    z_set_error(ERROR_NOT_SUPPORTED);
    return 0;
}

/* ---- resources: a module's image keeps its PE header and resource section, so the
 * directory is read where it lies (data directory 2). ---- */

#define RT_STRING 6

/* The entry for id under a directory (any entry when id is 0), as its offset field. */
static uint32_t res_entry(uint32_t base, uint32_t dir, uint32_t id) {
    const uint16_t *d = (const uint16_t *)Z_MEM(dir);
    uint32_t n = d[6] + d[7];
    const uint32_t *e = U32(dir + 16);
    for (uint32_t i = 0; i < n; i++)
        if (!id || e[2 * i] == id)
            return e[2 * i + 1];
    return 0;
}

/* String id of module h: its address (a count word, then the characters), or 0. A
 * table holds 16 strings, table id/16 + 1, each counted; the first language is used. */
static uint32_t res_string(uint32_t h, uint32_t id) {
    const struct z_mod *m = h ? mod_at(h) : exe();
    if (!m || W16(m->lo)[0] != 0x5a4d)
        return 0;
    uint32_t pe = m->lo + U32(m->lo + 0x3c)[0], rva = U32(pe + 24 + 96 + 2 * 8)[0];
    if (!rva)
        return 0;
    uint32_t base = m->lo + rva, o;
    if (!(o = res_entry(base, base, RT_STRING)) || !(o & 0x80000000u))
        return 0;
    if (!(o = res_entry(base, base + (o & 0x7fffffffu), id / 16 + 1)) || !(o & 0x80000000u))
        return 0;
    if (!(o = res_entry(base, base + (o & 0x7fffffffu), 0)) || (o & 0x80000000u))
        return 0;
    uint32_t s = m->lo + U32(base + o)[0];
    for (uint32_t i = 0; i < id % 16; i++)
        s += 2 + 2 * W16(s)[0];
    return W16(s)[0] ? s : 0;
}

/* LoadStringW: with no buffer, WinCE answers the string itself (its count is the word
 * before it; zmedia_serv's FUN_41a26d14 reads it there). The firmware's strings were
 * built with their NUL, which the count includes (zmedia_serv's 0x2008 is "the ;an ;a ;
 * [;(;';", the prefixes sorting skips). */
uint32_t shim_LoadStringW(uint32_t h, uint32_t id, uint32_t buf, uint32_t n) {
    uint32_t s = res_string(h, id);
    if (!s) {
        fprintf(stderr, "zrt: LoadStringW(0x%x, 0x%x): no such string\n", h, id);
        z_set_error(ERROR_RESOURCE_NAME_NOT_FOUND);
        return 0;
    }
    uint32_t len = W16(s)[0];
    if (!W16(s + 2)[len - 1])
        len--;
    if (!buf)
        return s + 2;
    if (!n)
        return 0;
    if (len > n - 1)
        len = n - 1;
    memcpy(W16(buf), W16(s + 2), 2 * len);
    W16(buf)[len] = 0;
    return len;
}

uint32_t shim_DisableThreadLibraryCalls(uint32_t module) { return 1; }

uint32_t shim_TerminateProcess(uint32_t process, uint32_t code) {
    if (process != CURRENT_PROCESS && process != z_process_id())
        z_stop("TerminateProcess(0x%x, %u): another process", process, code);
    fprintf(stderr, "zrt: TerminateProcess(current, %u): the run ends\n", code);
    fflush(NULL);
    _exit((int)code);
}

/* WinCE's SetSystemPowerState(state name, flags, options): a named state such as
 * "ColdReboot" (zconfig_serv asks for one when its start-up fails) or a reset flag
 * restarts the device, which ends the run here. Ghidra's prototype has two parameters. */
uint32_t shim_SetSystemPowerState(uint32_t state, uint32_t flags) {
    char name[64] = "";
    if (state) {
        const uint16_t *w = W16(state);
        for (int i = 0; w[i] && i < 63; i++)
            name[i] = w[i] < 0x80 ? (char)w[i] : '?';
    }
    z_stop("SetSystemPowerState(\"%s\", 0x%x): the device would restart", name, flags);
}

/* ---- processes: each exe of the build has an OS process of its own, forked by zrun.c and
 * waiting; CreateProcessW attaches its DLLs there and runs its entry on a new thread.
 * zam_serv (the application manager) starts the shell this way: HKLM\Services\ZAM's
 * DefaultApp is gemstone.exe. ---- */

#define MAX_LAUNCHED 8

uint32_t shim_DuplicateHandle(uint32_t from, uint32_t h, uint32_t to, uint32_t out, uint32_t access, uint32_t inherit,
                              uint32_t options);

/* Shared: zrun.c (services.exe) waits for the processes any process started. */
static struct launches {
    pthread_mutex_t lock;
    uint32_t handles[MAX_LAUNCHED];
    int n;
} *L;

__attribute__((constructor)) static void init(void) {
    L = z_shalloc(sizeof *L);
    z_shared_mutex(&L->lock);
}

/* In the exe's own process: its DLLs attached (zrun.c), then its entry on a new thread. */
struct start { uint32_t entry, a[4], h, thread, tid; };

static uint32_t start_here(void *p) {
    struct start *s = p;
    if (z_on_start)
        z_on_start();
    s->h = z_spawn(s->entry, s->a, &s->tid, &s->thread);
    return 1;
}

/* The build's exe named by a path or command line (its last path part, up to a space when
 * it's a command line), or 0. */
static const struct z_mod *exe_named(uint32_t s, int command, uint32_t *rest) {
    char name[64];
    const uint16_t *w = W16(s);
    uint32_t i = 0, start = 0, n = 0;
    if (command && w[0] == '"')
        i = start = 1;
    for (; w[i] && !(command && (w[i] == ' ' || w[i] == '"')); i++)
        if (w[i] == '\\' || w[i] == '/')
            start = i + 1;
    if (rest) {
        uint32_t r = i + (w[i] == '"');
        while (w[r] == ' ')
            r++;
        *rest = s + 2 * r;
    }
    for (uint32_t k = start; k < i && n < sizeof name - 1; k++)
        name[n++] = w[k] < 0x80 ? (char)w[k] : '?';
    name[n] = 0;
    for (const struct z_mod *const *m = z_mods; *m; m++)
        if (!(*m)->dll && (*m)->entry && (*m)->lo < Z_SHIM_LO && !strcasecmp((*m)->name, name))
            return *m;
    char with_exe[72];
    snprintf(with_exe, sizeof with_exe, "%s.exe", name);
    for (const struct z_mod *const *m = z_mods; *m; m++)
        if (!(*m)->dll && (*m)->entry && (*m)->lo < Z_SHIM_LO && !strcasecmp((*m)->name, with_exe))
            return *m;
    fprintf(stderr, "zrt: CreateProcessW(\"%s\"): not in the build\n", name);
    return 0;
}

/* Start exe m with a command line (a wide string, or 0): handles to its process and its
 * thread (the same object here) and the thread's id. zrun.c calls it too, when no service
 * starts anything. */
void z_create_process(const struct z_mod *m, uint32_t args, uint32_t *h, uint32_t *thread, uint32_t *tid) {
    uint32_t n = args ? z_wlen(args) : 0, line = z_calloc(2 * (n + 1));
    if (n)
        memcpy(Z_MEM(line), Z_MEM(args), 2 * n);
    struct start *st = z_shalloc(sizeof *st);
    *st = (struct start){m->entry, {m->lo, 0, line, 5}};
    int proc = z_proc_of(m->name);
    fprintf(stderr, "zrt: CreateProcessW: %s starts%s\n", m->name, proc < 0 ? " (in this process: none of its own)" : "");
    z_call_in(proc < 0 ? z_proc : proc, start_here, st);
    *h = st->h, *thread = st->thread, *tid = st->tid;
    z_shfree(st);
    uint32_t box = z_alloc(4);
    shim_DuplicateHandle(CURRENT_PROCESS, *h, CURRENT_PROCESS, box, 0, 0, 2);   /* zrun's own */
    pthread_mutex_lock(&L->lock);
    if (L->n < MAX_LAUNCHED)
        L->handles[L->n++] = U32(box)[0];
    else
        shim_CloseHandle(U32(box)[0]);
    pthread_mutex_unlock(&L->lock);
    z_free(box);
}

void z_wait_booted(void);   /* devices.c */

/* PROCESS_INFORMATION: {hProcess, hThread, dwProcessId, dwThreadId}. The entry gets
 * WinMain's (hInstance, 0, command line, SW_SHOW). */
uint32_t shim_CreateProcessW(uint32_t app, uint32_t cmd, uint32_t psa, uint32_t tsa, uint32_t inherit, uint32_t flags,
                             uint32_t env, uint32_t cwd, uint32_t si, uint32_t pi) {
    uint32_t args = 0;
    const struct z_mod *m = app ? exe_named(app, 0, 0) : cmd ? exe_named(cmd, 1, &args) : 0;
    if (!m) {
        z_set_error(ERROR_FILE_NOT_FOUND);
        return 0;
    }
    if (app)
        args = cmd;
    uint32_t h, thread, tid;
    z_wait_booted();
    z_create_process(m, args, &h, &thread, &tid);
    if (pi) {
        uint32_t v[4] = {h, thread, 0x1000 + tid, tid};
        memcpy(Z_MEM(pi), v, sizeof v);
    } else {
        shim_CloseHandle(h);
        shim_CloseHandle(thread);
    }
    return 1;
}

int z_launched(void) {
    pthread_mutex_lock(&L->lock);
    int n = L->n;
    pthread_mutex_unlock(&L->lock);
    return n;
}

/* Until every started process has returned from its entry. */
void z_wait_launched(void) {
    for (int i = 0; i < z_launched(); i++) {
        pthread_mutex_lock(&L->lock);
        uint32_t h = L->handles[i];
        pthread_mutex_unlock(&L->lock);
        z_wait(1, &h, INFINITE, 0);
    }
}
