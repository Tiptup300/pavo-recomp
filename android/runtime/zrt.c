/* zrt: z_call over the module tables, and how the runtime reports a stop (zrt.h). */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include "zrt.h"

const struct z_mod *z_module(uint32_t a) {
    for (const struct z_mod *const *m = z_mods; *m; m++)
        if (a >= (*m)->lo && a < (*m)->hi)
            return *m;
    return 0;
}

/* The thread's last few targets, newest at z_last_n - 1 (mod 4), for a fault report. */
__thread uint32_t z_last[4];
__thread uint32_t z_last_n;

/* z_call_log(n): log this thread's next n indirect-call targets (a bring-up trace). */
static __thread uint32_t log_left;
void z_call_log(uint32_t n) { log_left = n; }

z_fn *z_call(uint32_t a) {
    z_last[z_last_n++ & 3] = a;
    if (log_left && log_left--)
        fprintf(stderr, "zrt: call %08x\n", a);
    const struct z_mod *m = z_module(a);
    if (!m)
        z_stop("call to 0x%08x: outside every module", a);
    uint32_t lo = 0, hi = m->n;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (m->tab[mid].a == a)
            return m->tab[mid].f;
        if (m->tab[mid].a < a)
            lo = mid + 1;
        else
            hi = mid;
    }
    z_stop("call to %s+0x%x (0x%08x): no function starts there", m->name, a - m->lo, a);
}

void halt_baddata(void) {
    z_stop("halt_baddata: the code ran into bytes that don't decode (WinCE's DebugBreak?)");
}

void z_stub(const char *name, int *seen, uint64_t a, uint64_t b, uint64_t c, uint64_t d) {
    if (!__atomic_exchange_n(seen, 1, __ATOMIC_RELAXED))
        fprintf(stderr, "zrt: stub %s(0x%x, 0x%x, 0x%x, 0x%x)\n", name, (uint32_t)a, (uint32_t)b, (uint32_t)c,
                (uint32_t)d);
}

void (*z_on_stop)(void);
void (*z_on_start)(void);

void z_stop(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    fputs("zrt: stop: ", stderr);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
    if (z_on_stop)
        z_on_stop();
    abort();
}
