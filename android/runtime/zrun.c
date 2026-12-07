/* zrun: runs the first slice (bring-up, PLAN.md step 7) on the Android emulator or a phone.
 *   zrun DIR    DIR holds image.txt and image.bin (tools/zlink.py); tools/zrun.py pushes
 *               them with this program, runs it and reads the report
 * It loads the images into the region (zload.c), then forks one process per exe in the
 * build (gemstone.exe), each waiting to be started, and is services.exe itself: on a
 * thread with a region stack it attaches the DLLs services.exe loads, as WinCE's loader
 * did (DllMain(module, DLL_PROCESS_ATTACH, 0), in link order), starts the services
 * (devices.c), and waits for the processes they start (zam_serv starts gemstone.exe;
 * process.c attaches that process's DLLs there, then runs its entry with (hInstance, 0,
 * the command line, SW_SHOW)). A process's DLLs are the ones it imports, through other
 * DLLs: services.exe's are the DLLs no exe imports (the services) and theirs.
 *
 * Stubs log their name the first time they're hit; a fault or a stop prints its address
 * and the chain of return addresses, which tools/zrun.py turns into function names. A
 * process that faults ends the run; so does a timeout, after every process has printed
 * where its threads wait. */
#define _GNU_SOURCE
#include <dirent.h>
#include <dlfcn.h>
#include <inttypes.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>
#include "zrt.h"

void z_start_services(void);   /* android/shim/devices.c */
int z_launched(void);          /* android/shim/process.c */
void z_wait_launched(void);
void z_create_process(const struct z_mod *m, uint32_t args, uint32_t *h, uint32_t *thread, uint32_t *tid);

#define MAX_CHILDREN 8
static int children[MAX_CHILDREN], nchildren;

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

/* pc, lr and the frame records: [fp] = the caller's fp, [fp + 8] = the return address,
 * followed while they stay on a region stack and go up. */
static void frames(ucontext_t *uc) {
    uintptr_t pc = uc->uc_mcontext.pc, fp = uc->uc_mcontext.regs[29];
    frame("pc", pc);
    frame("lr", uc->uc_mcontext.regs[30]);
    for (int i = 0; i < 64 && fp >= Z_STACKS_LO && fp + 16 <= Z_STACKS_HI && !(fp & 7); i++) {
        uintptr_t next = *(uint64_t *)fp, ret = *(uint64_t *)(fp + 8);
        frame("at", ret);
        if (next <= fp)
            break;
        fp = next;
    }
}

static void on_fault(int sig, siginfo_t *si, void *ucv) {
    ucontext_t *uc = ucv;
    uintptr_t a = (uintptr_t)si->si_addr;
    const struct z_mod *m = a < 0x100000000ull ? z_module((uint32_t)a) : 0;
    const char *who = z_proc_name(z_proc);
    if (sig == SIGABRT)
        fprintf(stderr, "zrun: abort in %s\n", who);
    else if (m)
        fprintf(stderr, "zrun: fault in %s: signal %d at 0x%08" PRIxPTR " (%s+0x%" PRIxPTR ")\n", who, sig, a, m->name,
                a - m->lo);
    else if (a >= Z_STACKS_LO && a < Z_STACKS_HI && (a - Z_STACKS_LO) % Z_STACK < Z_PAGE)
        fprintf(stderr, "zrun: fault in %s: signal %d at 0x%08" PRIxPTR " (a stack's guard page: overflow)\n", who, sig, a);
    else
        fprintf(stderr, "zrun: fault in %s: signal %d at 0x%" PRIxPTR "%s\n", who, sig, a,
                a >= 0x100000000ull ? " (above 4 GB: a host pointer reached firmware code)" : "");
    fprintf(stderr, "zrun: registers");
    for (int i = 0; i < 31; i++)
        fprintf(stderr, " x%d=%" PRIx64, i, (uint64_t)uc->uc_mcontext.regs[i]);
    fprintf(stderr, "\n");
    extern __thread uint32_t z_last[4], z_last_n;
    fprintf(stderr, "zrun: last indirect calls (oldest first):");
    for (uint32_t i = z_last_n < 4 ? 0 : z_last_n - 4; i < z_last_n; i++)
        fprintf(stderr, " %08x", z_last[i & 3]);
    fprintf(stderr, "\n");
    frames(uc);
    fflush(stderr);
    _exit(3);
}

/* z_stop's frames, from its caller up. */
static void stop_frames(void) {
    uintptr_t fp = (uintptr_t)__builtin_frame_address(0);
    for (int i = 0; i < 64 && fp >= Z_STACKS_LO && fp + 16 <= Z_STACKS_HI && !(fp & 7); i++) {
        uintptr_t next = *(uint64_t *)fp, ret = *(uint64_t *)(fp + 8);
        frame("at", ret);
        if (next <= fp)
            break;
        fp = next;
    }
    fflush(stderr);
}

/* A hang: tools/zrun.py's `timeout` sends SIGTERM, and every thread prints where it is
 * ("zrun: thread N waits:" and its frames), then the run ends with 124 as timeout's own
 * would. */
static volatile int dumping;

static void on_dump(int sig, siginfo_t *si, void *ucv) {
    (void)sig;
    (void)si;
    fprintf(stderr, "zrun: thread %ld waits:\n", (long)syscall(SYS_gettid));
    frames(ucv);
    fflush(stderr);
    dumping = 0;
}

static volatile int ending;                  /* a timeout: children end without ending the run */

static void on_term(int sig) {
    (void)sig;
    if (ending++)
        return;
    for (int i = 0; i < nchildren; i++) {   /* each process prints its own threads */
        kill(children[i], SIGTERM);
        for (int k = 0; k < 300 && waitpid(children[i], 0, WNOHANG) == 0; k++)
            usleep(10000);
    }
    fprintf(stderr, "zrun: timed out; each thread's frames in %s:\n", z_proc_name(z_proc));
    DIR *d = opendir("/proc/self/task");
    struct dirent *e;
    while (d && (e = readdir(d))) {
        long tid = atol(e->d_name);
        if (tid <= 0)
            continue;
        dumping = 1;
        syscall(SYS_tgkill, getpid(), tid, SIGUSR1);
        for (int i = 0; i < 100 && dumping; i++)
            usleep(10000);
    }
    fflush(stderr);
    _exit(124);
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
    struct sigaction du = {0};
    du.sa_sigaction = on_dump;
    du.sa_flags = SA_SIGINFO | SA_RESTART;
    sigemptyset(&du.sa_mask);
    sigaction(SIGUSR1, &du, NULL);
    signal(SIGTERM, on_term);
}

/* ---- each process's DLLs ---- */

#define MAX_MODS 64

static int index_of(const char *name) {
    for (int i = 0; z_mods[i]; i++)
        if (!strcmp(z_mods[i]->name, name))
            return i;
    return -1;
}

/* Mark in[] every module reachable from the marked ones through z_deps. */
static void reach(int in[MAX_MODS]) {
    for (int more = 1; more;) {
        more = 0;
        for (const struct z_dep *d = z_deps; d->module; d++) {
            int a = index_of(d->module), b = index_of(d->uses);
            if (a >= 0 && b >= 0 && in[a] && !in[b])
                in[b] = more = 1;
        }
    }
}

static int is_exe(const struct z_mod *m) { return !m->dll && m->entry && m->lo < Z_SHIM_LO; }

/* DllMain(module, DLL_PROCESS_ATTACH, 0) for this process's DLLs, in link order, once. */
static void attach(void) {
    static int done;
    if (done++)
        return;
    int in[MAX_MODS] = {0};
    if (z_proc == 0) {                       /* services.exe: the DLLs no exe imports */
        int exes[MAX_MODS] = {0};
        for (int i = 0; z_mods[i]; i++)
            exes[i] = is_exe(z_mods[i]);
        reach(exes);
        for (int i = 0; z_mods[i]; i++)
            in[i] = z_mods[i]->dll && !exes[i];
    } else
        in[index_of(z_proc_name(z_proc))] = 1;
    reach(in);
    for (int i = 0; z_mods[i]; i++) {
        const struct z_mod *m = z_mods[i];
        if (!in[i] || !m->dll || !m->entry)
            continue;
        fprintf(stderr, "zrun: %s: %s: DllMain(0x%08x, 1, 0)\n", z_proc_name(z_proc), m->name, m->lo);
        uint32_t r = z_call(m->entry)(m->lo, 1u, 0u);
        fprintf(stderr, "zrun: %s: %s: DllMain returned %u\n", z_proc_name(z_proc), m->name, r);
    }
}

static void *start(void *arg) {
    (void)arg;
    catch_faults();   /* the alternate signal stack is per thread */
    attach();
    z_start_services();   /* services.exe's boot: before the shell starts */
    /* The application manager (zam_serv) starts the shell itself, from a thread of its
     * own; without it in the build, zrun starts each exe. */
    for (int i = 0; i < 100 && !z_launched(); i++)
        usleep(100000);
    if (z_launched()) {
        z_wait_launched();
        fprintf(stderr, "zrun: every started process returned\n");
        return NULL;
    }
    for (const struct z_mod *const *m = z_mods; *m; m++) {
        uint32_t h, thread, tid;
        if (is_exe(*m))
            z_create_process(*m, 0, &h, &thread, &tid);
    }
    z_wait_launched();
    fprintf(stderr, "zrun: every started process returned\n");
    return NULL;
}

/* services.exe: a process that ends ends the run (a fault prints its frames first). */
static void *watch_children(void *arg) {
    (void)arg;
    for (;;) {
        int st, pid = waitpid(-1, &st, 0);
        if (pid < 0)
            return NULL;
        if (ending)
            continue;
        const char *who = "?";
        for (int i = 0; i < nchildren; i++)
            if (children[i] == pid)
                who = z_proc_name(i + 1);
        if (WIFSIGNALED(st))
            fprintf(stderr, "zrun: %s ended by signal %d\n", who, WTERMSIG(st));
        else
            fprintf(stderr, "zrun: %s ended with %d\n", who, WEXITSTATUS(st));
        fflush(stderr);
        for (int i = 0; i < nchildren; i++)
            kill(children[i], SIGKILL);
        _exit(WIFSIGNALED(st) ? 128 + WTERMSIG(st) : WEXITSTATUS(st) ? WEXITSTATUS(st) : 0);
    }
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
    z_on_stop = stop_frames;
    if (z_load(argv[1]))
        return 5;
    /* One process per exe, forked before any thread starts. */
    for (const struct z_mod *const *m = z_mods; *m; m++) {
        if (!is_exe(*m))
            continue;
        int p = z_proc_add((*m)->name), pid = p < 0 ? -1 : fork();
        if (pid < 0) {
            fprintf(stderr, "zrun: no process for %s\n", (*m)->name);
            return 4;
        }
        if (pid == 0) {
            prctl(PR_SET_PDEATHSIG, SIGKILL);   /* services.exe gone: so is this */
            nchildren = 0;
            z_proc_enter(p);
            z_on_start = attach;
            for (;;)
                pause();                     /* process.c starts the exe through the mailbox */
        }
        children[nchildren++] = pid;
    }
    z_proc_enter(0);
    pthread_t w;
    pthread_create(&w, 0, watch_children, 0);
    pthread_detach(w);
    uint64_t t;
    if (z_thread(start, NULL, &t)) {
        fprintf(stderr, "zrun: can't start the firmware thread\n");
        return 4;
    }
    z_join(t);
    fprintf(stderr, "zrun: done\n");
    return 0;
}
