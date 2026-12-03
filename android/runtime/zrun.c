/* zrun: runs the first slice (bring-up, PLAN.md step 7) on the Android emulator or a phone.
 *   zrun DIR    DIR holds image.txt and image.bin (tools/zlink.py); tools/zrun.py pushes
 *               them with this program, runs it and reads the report
 * It loads the images into the region (zload.c), then on a thread with a region stack
 * calls each DLL's entry point as WinCE's loader did (DllMain(module, DLL_PROCESS_ATTACH,
 * 0), in link order: zd3d, xmllite, xuidll) and gemstone's (hInstance, 0, an empty
 * command line, SW_SHOW). Stubs log their name the first time they're hit; a fault or a
 * stop prints its address and the chain of return addresses, which tools/zrun.py turns
 * into function names. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <inttypes.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <ucontext.h>
#include <unistd.h>
#include "zrt.h"

void z_start_services(void);   /* android/shim/devices.c */

/* The table entry whose C function starts closest below pc: the firmware function pc is
 * probably in (the tables don't cover the runtime and libc, so it's only a hint for
 * names that repeat across modules, such as entry). */
static const struct z_mod *owner(uintptr_t pc, uint32_t *addr) {
    const struct z_mod *best = 0;
    uintptr_t at = 0;
    for (const struct z_mod *const *m = z_mods; *m; m++)
        for (uint32_t i = 0; i < (*m)->n; i++) {
            uintptr_t f = (uintptr_t)(*m)->tab[i].f;
            if (f <= pc && f > at)
                at = f, best = *m, *addr = (*m)->tab[i].a;
        }
    return best;
}

/* One frame per line, as "zrun: at OBJECT+0xOFFSET [module@address]" (tools/zrun.py
 * symbolizes them). */
static void frame(const char *what, uintptr_t pc) {
    Dl_info di;
    if (pc && dladdr((void *)pc, &di) && di.dli_fname) {
        const char *base = strrchr(di.dli_fname, '/');
        uint32_t a = 0;
        const struct z_mod *m = owner(pc, &a);
        fprintf(stderr, "zrun: %s %s+0x%" PRIxPTR " [%s@%08x]\n", what, base ? base + 1 : di.dli_fname,
                pc - (uintptr_t)di.dli_fbase, m ? m->name : "?", a);
    } else {
        fprintf(stderr, "zrun: %s 0x%" PRIxPTR "\n", what, pc);
    }
}

static void on_fault(int sig, siginfo_t *si, void *ucv) {
    ucontext_t *uc = ucv;
    uintptr_t a = (uintptr_t)si->si_addr;
    const struct z_mod *m = a < 0x100000000ull ? z_module((uint32_t)a) : 0;
    if (sig == SIGABRT)
        fprintf(stderr, "zrun: abort\n");
    else if (m)
        fprintf(stderr, "zrun: fault: signal %d at 0x%08" PRIxPTR " (%s+0x%" PRIxPTR ")\n", sig, a, m->name, a - m->lo);
    else if (a >= Z_STACKS_LO && a < Z_STACKS_HI && (a - Z_STACKS_LO) % Z_STACK < Z_PAGE)
        fprintf(stderr, "zrun: fault: signal %d at 0x%08" PRIxPTR " (a stack's guard page: overflow)\n", sig, a);
    else
        fprintf(stderr, "zrun: fault: signal %d at 0x%" PRIxPTR "%s\n", sig, a,
                a >= 0x100000000ull ? " (above 4 GB: a host pointer reached firmware code)" : "");
    uintptr_t pc = uc->uc_mcontext.pc, fp = uc->uc_mcontext.regs[29];
    frame("pc", pc);
    frame("lr", uc->uc_mcontext.regs[30]);
    /* The frame records: [fp] = the caller's fp, [fp + 8] = the return address. Only
     * followed while they stay on a region stack and go up. */
    for (int i = 0; i < 64 && fp >= Z_STACKS_LO && fp + 16 <= Z_STACKS_HI && !(fp & 7); i++) {
        uintptr_t next = *(uint64_t *)fp, ret = *(uint64_t *)(fp + 8);
        frame("at", ret);
        if (next <= fp)
            break;
        fp = next;
    }
    fflush(stderr);
    _exit(3);
}

static void catch_faults(void) {
    stack_t ss = {.ss_sp = malloc(1 << 16), .ss_size = 1 << 16};
    sigaltstack(&ss, NULL);
    struct sigaction sa = {0};
    sa.sa_sigaction = on_fault;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_RESETHAND;
    sigemptyset(&sa.sa_mask);
    int sigs[] = {SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGABRT, SIGTRAP};
    for (unsigned i = 0; i < sizeof sigs / sizeof sigs[0]; i++)
        sigaction(sigs[i], &sa, NULL);
}

static void *start(void *arg) {
    (void)arg;
    catch_faults();   /* the alternate signal stack is per thread */
    for (const struct z_mod *const *m = z_mods; *m; m++) {
        if (!(*m)->dll || !(*m)->entry)
            continue;
        fprintf(stderr, "zrun: %s: DllMain(0x%08x, 1, 0)\n", (*m)->name, (*m)->lo);
        uint32_t r = z_call((*m)->entry)((*m)->lo, 1u, 0u);
        fprintf(stderr, "zrun: %s: DllMain returned %u\n", (*m)->name, r);
    }
    z_start_services();   /* services.exe's boot: before the shell starts */
    for (const struct z_mod *const *m = z_mods; *m; m++) {
        if ((*m)->dll || !(*m)->entry || (*m)->lo >= Z_SHIM_LO)
            continue;
        uint32_t cmd = z_calloc(2);   /* an empty command line, UTF-16 */
        fprintf(stderr, "zrun: %s: entry(0x%08x, 0, 0x%08x, 5)\n", (*m)->name, (*m)->lo, cmd);
        z_call((*m)->entry)((*m)->lo, 0u, cmd, 5u);
        fprintf(stderr, "zrun: %s: entry returned\n", (*m)->name);
    }
    return NULL;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: zrun DIR\n");
        return 2;
    }
    setvbuf(stderr, NULL, _IOLBF, 0);
    /* A crash where on_fault can't run would otherwise get Android's crash report
     * (crash_dump), which takes minutes under the emulator's ARM translation. */
    prctl(PR_SET_DUMPABLE, 0);
    catch_faults();
    if (z_load(argv[1]))
        return 5;
    uint64_t t;
    if (z_thread(start, NULL, &t)) {
        fprintf(stderr, "zrun: can't start the firmware thread\n");
        return 4;
    }
    z_join(t);
    fprintf(stderr, "zrun: done\n");
    return 0;
}
